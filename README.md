# SpendWise – Smart Expense & Budget Planner

A full-stack personal expense and budget tracker built with **Python (Flask)**, **SQLite**, and **HTML/CSS/JS**.

## Features
- **Authentication & Multi-User Isolation:** Account registration, login/logout, password hashing with Werkzeug, and per-user budgets and expenses.
- **Dashboard & Analytics:** Monthly budget tracking, progress bar, daily spending guidance, category breakdown, and 6-month historical reports.
- **Expense Management & Exports:** Search, category filters, date range filters, clear filters, and CSV / Excel (`.xlsx`) exports.
- **Account & UX:** Toast notifications, profile updates (name/email), password change, and responsive mobile layout.
- **Security Basics:** Session-based CSRF tokens on write endpoints, security headers, and environment-driven config.

## Project Structure
- `app.py` – Flask backend, SQLite setup, auth, CRUD APIs, and exports
- `index.html` – Frontend UI and client logic
- `style.css` – Styling and responsive layout
- `.gitignore` – Excludes local database (`spendwise.db`) and cache files
- `spendwise.db` – Local SQLite database (created automatically on first run)

## Run Locally (Windows)
1. Install dependencies (Flask and openpyxl if exporting Excel):
   ```bash
   pip install flask openpyxl
