# Devaro To-Do List Web App

Devaro is a multi-user to-do app built for the ATF AI Challenge Warmup Exercise. Each user can manage multiple lists and track open and completed tasks. The server stores changes and limits access to the account that owns each list and its tasks.

## Live demo

The planned Render address is [devaro-todo.onrender.com](https://devaro-todo.onrender.com/). Confirm the service URL and seed the judge account before sharing it for review.

## Judge account

The seed command creates the account with sample lists containing both open and completed tasks. The Render Blueprint runs it after the first successful deploy. Run the command below to set up the same account locally.

| Field | Value |
| --- | --- |
| Email | `judge@devaro.dev` |
| Password | `DevaroTest123` |

## Features

- Sign up, log in, and log out. Sessions persist across page refreshes.
- See inline messages for missing credentials, duplicate emails, and invalid logins.
- Create, rename, and delete lists. List deletion asks for confirmation.
- Add, edit, delete, and mark tasks open or complete. Each list shows its open-task count, and completed tasks appear at the bottom with strikethrough text.
- Store data with SQLAlchemy and check list ownership on the server when reading or changing tasks.

The app uses Python 3.11, FastAPI, Uvicorn, Jinja2, and responsive CSS. It uses SQLite locally, supports PostgreSQL on Render, and authenticates with bcrypt password hashes and signed `HttpOnly` session cookies.

## Run locally

1. Clone the repository and create a virtual environment with Python 3.11.

   ```sh
   git clone https://github.com/devarotech-collab/devaro-todo.git
   cd devaro-todo
   python -m venv .venv
   ```

2. Activate the environment and copy the sample settings.

   **Windows PowerShell**

   ```powershell
   .\.venv\Scripts\Activate.ps1
   Copy-Item .env.example .env
   ```

   If PowerShell blocks activation, copy the settings file and use `.\.venv\Scripts\python.exe` in place of `python` for the remaining commands.

   **macOS or Linux**

   ```sh
   source .venv/bin/activate
   cp .env.example .env
   ```

3. Install the dependencies and generate a session signing key. Set `SECRET_KEY` in `.env` to the generated value. Keep `DATABASE_URL=sqlite:///./todo.db` for local SQLite.

   ```sh
   python -m pip install -r requirements.txt
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

4. From the repository root, seed the judge account and start the server.

   ```sh
   python -m app.seed_demo
   python -m uvicorn app.main:app --reload
   ```

5. Open [http://127.0.0.1:8000](http://127.0.0.1:8000/) and sign in. For an empty database, skip the seed command and create an account on the sign-up page. Running the seed again preserves an existing judge account and its lists.

## Deploy to Render

1. In Render, choose **New > Blueprint** and select the branch of this repository that contains [`render.yaml`](render.yaml). The Blueprint defines the Python web service, its private PostgreSQL connection, and a generated session signing key. [Render Blueprint setup](https://render.com/docs/infrastructure-as-code)
2. After the first deploy and its seed command succeed, open the web service's HTTPS URL and sign in with the judge account. The dashboard should show **Launch checklist**, **This week**, and **Personal errands**.

The Blueprint uses Render's free plans for the demo. Free PostgreSQL databases expire 30 days after creation. [Render free plan limits](https://render.com/docs/free)
