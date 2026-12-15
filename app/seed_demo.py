from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.auth import hash_password
from app.database import SessionLocal
from app.models import TodoItem, TodoList, User

DEMO_EMAIL = "judge@devaro.dev"
DEMO_PASSWORD = "DevaroTest123"

DEMO_LISTS = {
    "Launch checklist": (
        ("Review the dashboard on mobile", False),
        ("Prepare the demo walkthrough", False),
        ("Confirm the launch date", True),
    ),
    "This week": (
        ("Plan next week's priorities", False),
        ("Send the meeting notes", True),
    ),
    "Personal errands": (
        ("Pick up a library hold", False),
        ("Make a grocery list", True),
    ),
}


def seed_demo() -> bool:
    existing_judge = select(User.id).where(User.email == DEMO_EMAIL)
    try:
        with SessionLocal.begin() as db:
            if db.scalar(existing_judge) is not None:
                return False

            judge = User(email=DEMO_EMAIL, password_hash=hash_password(DEMO_PASSWORD))
            judge.lists = [
                TodoList(
                    name=name,
                    items=[TodoItem(text=text, is_done=is_done) for text, is_done in tasks],
                )
                for name, tasks in DEMO_LISTS.items()
            ]
            db.add(judge)
    except IntegrityError:
        # A concurrent seed or sign-up may have claimed the email first.
        with SessionLocal() as db:
            if db.scalar(existing_judge) is not None:
                return False
        raise
    return True


if __name__ == "__main__":
    # Import the web entry point to run its shared schema setup on a fresh or legacy database.
    from app import main  # noqa: F401

    if seed_demo():
        print(f"Created {DEMO_EMAIL} with {len(DEMO_LISTS)} sample lists.")
    else:
        print(f"{DEMO_EMAIL} already exists. Its password and tasks were preserved.")
