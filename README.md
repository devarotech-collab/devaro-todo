\# Devaro To-Do List Web App



A multi-user To-Do List web application built for the ATF AI Challenge Warmup Exercise. Users can register, log in, manage multiple task lists, and track open vs. completed items with server-side persistence and strict per-user data isolation.



\## Live Demo

\- \*\*Live URL:\*\* https://YOUR-APP-NAME.onrender.com \*(update after Render deployment)\*



\## Test Account (For Judges)

Use these credentials to test immediately with pre-populated lists and a mix of open and completed items:

\- \*\*Email:\*\* `judge@devaro.dev`

\- \*\*Password:\*\* `DevaroTest123`



\## Tech Stack \& Hosting

\- \*\*Backend:\*\* Python 3.11, FastAPI, Uvicorn

\- \*\*Database:\*\* SQLAlchemy ORM (SQLite locally, PostgreSQL in production)

\- \*\*Authentication \& Security:\*\* `bcrypt` password hashing, signed `HttpOnly` session cookies (`itsdangerous`), server-side ownership checks on all list and item routes

\- \*\*Frontend:\*\* Jinja2 HTML templates + responsive CSS (mobile and desktop)

\- \*\*Hosting:\*\* Render (Web Service + Managed PostgreSQL over HTTPS)



\## Features

\- Sign up, log in, log out, and persistent sessions across page refreshes

\- Clear inline error messages for empty fields, duplicate emails, and invalid credentials

\- Create, rename, and delete lists (with confirmation)

\- Add, edit, toggle done/open, and delete items

\- Open-item counter badge per list; completed items are struck through and moved to the bottom

\- Full server-side persistence and strict per-user authorization (IDOR protection)



\## Run Locally

1\. Clone the repository and enter the folder:

&#x20;  ```bash

&#x20;  git clone \[https://github.com/devarotech-collab/devaro-todo.git](https://github.com/devarotech-collab/devaro-todo.git)

&#x20;  cd devaro-todo

