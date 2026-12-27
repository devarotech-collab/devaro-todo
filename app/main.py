import os
import secrets
from datetime import datetime, date, timedelta, timezone
from urllib.parse import urlencode
from dotenv import load_dotenv
from starlette.middleware.sessions import SessionMiddleware
from authlib.integrations.starlette_client import OAuth

load_dotenv()

from fastapi import FastAPI, Request, Depends, Form, HTTPException
from fastapi.responses import RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import inspect, text as sql_text

from app.database import Base, engine, get_db
from app.models import User, TodoList, TodoItem
from app.auth import (
    hash_password,
    verify_password,
    create_session_token,
    get_current_user,
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE,
)
from app.password_reset import (
    create_reset_token,
    verify_reset_token,
    send_reset_email,
)

# Create database tables automatically on startup
Base.metadata.create_all(bind=engine)


def ensure_todo_columns():
    """Safely add new columns to existing databases (SQLite or PostgreSQL)."""
    table_name = TodoItem.__tablename__
    inspector = inspect(engine)
    if table_name in inspector.get_table_names():
        columns = [col["name"] for col in inspector.get_columns(table_name)]
        migrations = [
            ("priority", "VARCHAR(20) NOT NULL DEFAULT 'medium'"),
            ("due_date", "DATE"),
            ("notes", "TEXT"),
            ("completed_at", "TIMESTAMP"),
        ]
        with engine.begin() as conn:
            for col_name, col_type in migrations:
                if col_name not in columns:
                    conn.execute(
                        sql_text(
                            f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}"
                        )
                    )


ensure_todo_columns()

app = FastAPI(title="Devaro To-Do App")

app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SECRET_KEY", "dev-secret-change-me"),
    same_site="lax",
    https_only=False,
)

oauth = OAuth()
oauth.register(
    name="google",
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")

VALID_PRIORITIES = {"low", "medium", "high"}


def clean_priority(value: str) -> str:
    val = (value or "medium").strip().lower()
    return val if val in VALID_PRIORITIES else "medium"


def parse_due_date(value: str | None) -> date | None:
    """Convert YYYY-MM-DD string from HTML date input into a Python date."""
    if not value or not value.strip():
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def is_https(request: Request) -> bool:
    """Detect HTTPS locally or behind Render/Vercel reverse proxies."""
    return (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto") == "https"
    )


def set_session_cookie(response: RedirectResponse, request: Request, user_id: int):
    token = create_session_token(user_id)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=is_https(request),
    )


# -------------------- AUTH ROUTES --------------------

@app.get("/signup", response_class=HTMLResponse)
def signup_page(
    request: Request,
    email: str = "",
    error: str | None = None,
    current_user: User | None = Depends(get_current_user),
):
    if current_user:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(
        request, "signup.html", {"error": error, "email": email}
    )


@app.post("/signup", response_class=HTMLResponse)
def signup_submit(
    request: Request,
    email: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    clean_email = email.strip().lower()
    if not clean_email or not password:
        return templates.TemplateResponse(
            request,
            "signup.html",
            {"error": "Email and password are required.", "email": clean_email},
            status_code=400,
        )
    if len(password) < 6:
        return templates.TemplateResponse(
            request,
            "signup.html",
            {"error": "Password must be at least 6 characters.", "email": clean_email},
            status_code=400,
        )
    existing = db.query(User).filter(User.email == clean_email).first()
    if existing:
        return templates.TemplateResponse(
            request,
            "signup.html",
            {"error": "An account with this email already exists.", "email": clean_email},
            status_code=400,
        )

    user = User(email=clean_email, password_hash=hash_password(password))
    db.add(user)
    db.commit()
    db.refresh(user)

    response = RedirectResponse(url="/", status_code=303)
    set_session_cookie(response, request, user.id)
    return response


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, current_user: User | None = Depends(get_current_user)):
    if current_user:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None, "email": ""})


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    clean_email = email.strip().lower()
    if not clean_email or not password:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Please enter both email and password.", "email": clean_email},
            status_code=400,
        )

    user = db.query(User).filter(User.email == clean_email).first()
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Invalid email or password.", "email": clean_email},
            status_code=401,
        )

    response = RedirectResponse(url="/", status_code=303)
    set_session_cookie(response, request, user.id)
    return response


@app.post("/logout")
def logout():
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return response


# -------------------- GOOGLE OAUTH ROUTES --------------------

@app.get("/auth/google")
async def google_login(request: Request, mode: str = "login"):
    if not os.getenv("GOOGLE_CLIENT_ID") or not os.getenv("GOOGLE_CLIENT_SECRET"):
        return RedirectResponse(url="/login", status_code=303)

    request.session["oauth_mode"] = "signup" if mode == "signup" else "login"

    redirect_uri = str(request.url_for("google_callback"))
    if request.headers.get("x-forwarded-proto") == "https" and redirect_uri.startswith("http://"):
        redirect_uri = redirect_uri.replace("http://", "https://", 1)

    return await oauth.google.authorize_redirect(
        request, redirect_uri, prompt="select_account"
    )


@app.get("/auth/google/callback", name="google_callback")
async def google_callback(request: Request, db: Session = Depends(get_db)):
    try:
        token = await oauth.google.authorize_access_token(request)
        user_info = token.get("userinfo")
    except Exception as exc:
        print(f"Google OAuth error: {exc}")
        return RedirectResponse(url="/login", status_code=303)

    if not user_info or not user_info.get("email"):
        return RedirectResponse(url="/login", status_code=303)

    clean_email = user_info["email"].strip().lower()
    mode = request.session.pop("oauth_mode", "login")
    user = db.query(User).filter(User.email == clean_email).first()

    if not user:
        if mode == "signup":
            user = User(
                email=clean_email,
                password_hash=hash_password(secrets.token_urlsafe(32)),
            )
            db.add(user)
            db.commit()
            db.refresh(user)
        else:
            params = urlencode(
                {
                    "email": clean_email,
                    "error": f"No account found for {clean_email}. Please sign up below with your email or Google.",
                }
            )
            return RedirectResponse(url=f"/signup?{params}", status_code=303)

    response = RedirectResponse(url="/", status_code=303)
    set_session_cookie(response, request, user.id)
    return response


# -------------------- PASSWORD RESET ROUTES --------------------

@app.get("/forgot-password", response_class=HTMLResponse)
def forgot_password_page(request: Request):
    return templates.TemplateResponse(
        request, "forgot_password.html", {"error": None, "message": None, "email": ""}
    )


@app.post("/forgot-password", response_class=HTMLResponse)
def forgot_password_submit(
    request: Request,
    email: str = Form(""),
    db: Session = Depends(get_db),
):
    clean_email = email.strip().lower()
    user = db.query(User).filter(User.email == clean_email).first()

    if user:
        token = create_reset_token(user.email)
        base_url = str(request.base_url).rstrip("/")
        if request.headers.get("x-forwarded-proto") == "https" and base_url.startswith("http://"):
            base_url = base_url.replace("http://", "https://", 1)
        reset_url = f"{base_url}/reset-password?token={token}"
        try:
            send_reset_email(user.email, reset_url)
        except Exception as exc:
            print(f"Email send error: {exc}")
            return templates.TemplateResponse(
                request,
                "forgot_password.html",
                {
                    "error": "Could not send email right now. Please try again later.",
                    "message": None,
                    "email": clean_email,
                },
                status_code=500,
            )

    return templates.TemplateResponse(
        request,
        "forgot_password.html",
        {
            "error": None,
            "message": f"Your Password Reset link has been sent to {clean_email}",
            "email": "",
        },
    )


@app.get("/reset-password", response_class=HTMLResponse)
def reset_password_page(request: Request, token: str = ""):
    email = verify_reset_token(token) if token else None
    if not email:
        return templates.TemplateResponse(
            request,
            "reset_password.html",
            {
                "error": "This reset link is invalid or has expired. Please request a new one.",
                "token": None,
            },
            status_code=400,
        )
    return templates.TemplateResponse(
        request, "reset_password.html", {"error": None, "token": token}
    )


@app.post("/reset-password", response_class=HTMLResponse)
def reset_password_submit(
    request: Request,
    token: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    email = verify_reset_token(token)
    if not email:
        return templates.TemplateResponse(
            request,
            "reset_password.html",
            {"error": "This reset link is invalid or has expired.", "token": None},
            status_code=400,
        )
    if len(password) < 6:
        return templates.TemplateResponse(
            request,
            "reset_password.html",
            {"error": "Password must be at least 6 characters.", "token": token},
            status_code=400,
        )

    user = db.query(User).filter(User.email == email).first()
    if user:
        user.password_hash = hash_password(password)
        db.commit()

    return RedirectResponse(url="/login", status_code=303)


# -------------------- DASHBOARD & LIST ROUTES --------------------

@app.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    list_id: int | None = None,
    view: str = "all",
    status: str = "all",
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return RedirectResponse(url="/login", status_code=303)

    user_lists = (
        db.query(TodoList)
        .filter(TodoList.user_id == current_user.id)
        .order_by(TodoList.created_at.asc())
        .all()
    )

    # Gather all tasks across all of the user's lists for analytics
    all_items = [item for lst in user_lists for item in lst.items]
    today = date.today()

    # 1. Stat cards
    total_tasks = len(all_items)
    completed_tasks = sum(1 for i in all_items if i.is_done)
    open_tasks = total_tasks - completed_tasks
    overdue_tasks = sum(
        1 for i in all_items if not i.is_done and i.due_date and i.due_date < today
    )
    today_items = [i for i in all_items if i.due_date == today]
    upcoming_count = sum(
        1 for i in all_items if not i.is_done and i.due_date and i.due_date > today
    )

    # 2. Progress ring (uses Today's tasks if any exist, otherwise overall progress)
    if today_items:
        ring_total = len(today_items)
        ring_done = sum(1 for i in today_items if i.is_done)
        ring_label = f"{ring_done} of {ring_total} due today"
    else:
        ring_total = total_tasks
        ring_done = completed_tasks
        ring_label = (
            f"{ring_done} of {ring_total} tasks complete"
            if total_tasks
            else "Nothing due"
        )
    progress_percent = int(round((ring_done / ring_total) * 100)) if ring_total > 0 else 0

    # 3. Last 7 days completed chart (Mon-Sun)
    last_7_days = []
    for offset in range(6, -1, -1):
        day = today - timedelta(days=offset)
        count = sum(
            1
            for i in all_items
            if i.is_done and i.completed_at and i.completed_at.date() == day
        )
        last_7_days.append({"label": day.strftime("%a"), "count": count})
    last_7_total = sum(d["count"] for d in last_7_days)

    # 4. Next deadlines (top 3 upcoming open tasks)
    next_deadlines = sorted(
        [i for i in all_items if not i.is_done and i.due_date and i.due_date >= today],
        key=lambda i: i.due_date,
    )[:3]

    # Sidebar list summaries
    list_summaries = []
    for lst in user_lists:
        open_count = sum(1 for item in lst.items if not item.is_done)
        list_summaries.append({"list": lst, "open_count": open_count})

    # Determine which items to display
    active_list = None
    if list_id is not None:
        active_list = next((l for l in user_lists if l.id == list_id), None)

    if active_list:
        filtered_items = list(active_list.items)
        view_title = active_list.name
    elif view == "today":
        filtered_items = today_items
        view_title = "Today"
    elif view == "upcoming":
        filtered_items = [i for i in all_items if i.due_date and i.due_date > today]
        view_title = "Upcoming"
    elif view == "overdue":
        filtered_items = [
            i for i in all_items if not i.is_done and i.due_date and i.due_date < today
        ]
        view_title = "Overdue"
    else:
        filtered_items = all_items
        view_title = "All tasks"

    # Apply All / Open / Done tab filter
    if status == "open":
        filtered_items = [i for i in filtered_items if not i.is_done]
    elif status == "done":
        filtered_items = [i for i in filtered_items if i.is_done]

    active_items = sorted(filtered_items, key=lambda i: (i.is_done, i.created_at))

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": current_user,
            "list_summaries": list_summaries,
            "active_list": active_list,
            "active_items": active_items,
            "current_view": view,
            "current_status": status,
            "view_title": view_title,
            "stats": {
                "total": total_tasks,
                "open": open_tasks,
                "completed": completed_tasks,
                "overdue": overdue_tasks,
                "today_count": len(today_items),
                "upcoming_count": upcoming_count,
                "progress_percent": progress_percent,
                "ring_label": ring_label,
                "last_7_days": last_7_days,
                "last_7_total": last_7_total,
                "next_deadlines": next_deadlines,
            },
        },
    )


@app.post("/lists")
def create_list(
    name: str = Form(""),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return RedirectResponse(url="/login", status_code=303)
    clean_name = name.strip()
    if not clean_name:
        return RedirectResponse(url="/", status_code=303)

    new_list = TodoList(name=clean_name, user_id=current_user.id)
    db.add(new_list)
    db.commit()
    db.refresh(new_list)
    return RedirectResponse(url=f"/?list_id={new_list.id}", status_code=303)


@app.post("/lists/{list_id}/rename")
def rename_list(
    list_id: int,
    name: str = Form(""),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return RedirectResponse(url="/login", status_code=303)

    todo_list = (
        db.query(TodoList)
        .filter(TodoList.id == list_id, TodoList.user_id == current_user.id)
        .first()
    )
    if not todo_list:
        raise HTTPException(status_code=404, detail="List not found")

    clean_name = name.strip()
    if clean_name:
        todo_list.name = clean_name
        db.commit()
    return RedirectResponse(url=f"/?list_id={list_id}", status_code=303)


@app.post("/lists/{list_id}/delete")
def delete_list(
    list_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return RedirectResponse(url="/login", status_code=303)

    todo_list = (
        db.query(TodoList)
        .filter(TodoList.id == list_id, TodoList.user_id == current_user.id)
        .first()
    )
    if not todo_list:
        raise HTTPException(status_code=404, detail="List not found")

    db.delete(todo_list)
    db.commit()
    return RedirectResponse(url="/", status_code=303)


# -------------------- ITEM ROUTES --------------------

@app.post("/lists/{list_id}/items")
def create_item(
    list_id: int,
    text: str = Form(""),
    priority: str = Form("medium"),
    due_date: str = Form(""),
    notes: str = Form(""),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return RedirectResponse(url="/login", status_code=303)

    todo_list = (
        db.query(TodoList)
        .filter(TodoList.id == list_id, TodoList.user_id == current_user.id)
        .first()
    )
    if not todo_list:
        raise HTTPException(status_code=404, detail="List not found")

    clean_text = text.strip()
    if clean_text:
        item = TodoItem(
            text=clean_text,
            list_id=todo_list.id,
            priority=clean_priority(priority),
            due_date=parse_due_date(due_date),
            notes=notes.strip() or None,
        )
        db.add(item)
        db.commit()
    return RedirectResponse(url=f"/?list_id={list_id}", status_code=303)


@app.post("/items/{item_id}/toggle")
def toggle_item(
    item_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return RedirectResponse(url="/login", status_code=303)

    item = (
        db.query(TodoItem)
        .join(TodoList)
        .filter(TodoItem.id == item_id, TodoList.user_id == current_user.id)
        .first()
    )
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")

    item.is_done = not item.is_done
    item.completed_at = datetime.now(timezone.utc) if item.is_done else None
    db.commit()
    return RedirectResponse(url=f"/?list_id={item.list_id}", status_code=303)


@app.post("/items/{item_id}/edit")
def edit_item(
    item_id: int,
    text: str = Form(""),
    priority: str = Form("medium"),
    due_date: str = Form(""),
    notes: str = Form(""),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return RedirectResponse(url="/login", status_code=303)

    item = (
        db.query(TodoItem)
        .join(TodoList)
        .filter(TodoItem.id == item_id, TodoList.user_id == current_user.id)
        .first()
    )
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")

    clean_text = text.strip()
    if clean_text:
        item.text = clean_text
        item.priority = clean_priority(priority)
        item.due_date = parse_due_date(due_date)
        item.notes = notes.strip() or None
        db.commit()
    return RedirectResponse(url=f"/?list_id={item.list_id}", status_code=303)


@app.post("/items/{item_id}/delete")
def delete_item(
    item_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not current_user:
        return RedirectResponse(url="/login", status_code=303)

    item = (
        db.query(TodoItem)
        .join(TodoList)
        .filter(TodoItem.id == item_id, TodoList.user_id == current_user.id)
        .first()
    )
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")

    parent_list_id = item.list_id
    db.delete(item)
    db.commit()
    return RedirectResponse(url=f"/?list_id={parent_list_id}", status_code=303)