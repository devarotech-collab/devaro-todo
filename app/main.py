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

# Create database tables automatically on startup
Base.metadata.create_all(bind=engine)


def ensure_priority_column():
    """Safely add the priority column to existing databases (SQLite or PostgreSQL)."""
    table_name = TodoItem.__tablename__
    inspector = inspect(engine)
    if table_name in inspector.get_table_names():
        columns = [col["name"] for col in inspector.get_columns(table_name)]
        if "priority" not in columns:
            with engine.begin() as conn:
                conn.execute(
                    sql_text(
                        f"ALTER TABLE {table_name} ADD COLUMN priority VARCHAR(20) NOT NULL DEFAULT 'medium'"
                    )
                )


ensure_priority_column()

app = FastAPI(title="Devaro To-Do App")

app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")

VALID_PRIORITIES = {"low", "medium", "high"}


def clean_priority(value: str) -> str:
    val = (value or "medium").strip().lower()
    return val if val in VALID_PRIORITIES else "medium"


def is_https(request: Request) -> bool:
    """Detect HTTPS locally or behind Render's reverse proxy."""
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
def signup_page(request: Request, current_user: User | None = Depends(get_current_user)):
    if current_user:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "signup.html", {"error": None, "email": ""})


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


# -------------------- DASHBOARD & LIST ROUTES --------------------

@app.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    list_id: int | None = None,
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

    # Calculate open item count for every list
    list_summaries = []
    for lst in user_lists:
        open_count = sum(1 for item in lst.items if not item.is_done)
        list_summaries.append({"list": lst, "open_count": open_count})

    active_list = None
    if list_id is not None:
        active_list = next((l for l in user_lists if l.id == list_id), None)
    if active_list is None and user_lists:
        active_list = user_lists[0]

    # Sort items: open items first, completed items at the bottom
    active_items = []
    if active_list:
        active_items = sorted(active_list.items, key=lambda i: (i.is_done, i.created_at))

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": current_user,
            "list_summaries": list_summaries,
            "active_list": active_list,
            "active_items": active_items,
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
    db.commit()
    return RedirectResponse(url=f"/?list_id={item.list_id}", status_code=303)


@app.post("/items/{item_id}/edit")
def edit_item(
    item_id: int,
    text: str = Form(""),
    priority: str = Form("medium"),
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