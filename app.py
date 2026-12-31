import csv
import io
import os
import re
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_file, send_from_directory, session
from openpyxl import Workbook
from openpyxl.styles import Font
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get("SPENDWISE_DB_PATH", str(BASE_DIR / "spendwise.db")))

# Always set SPENDWISE_SECRET_KEY to a long random string in production.
env_secret = os.environ.get("SPENDWISE_SECRET_KEY")
if env_secret:
    app.config["SECRET_KEY"] = env_secret
else:
    app.config["SECRET_KEY"] = "dev-only-change-this-secret-before-deployment"

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

cookie_secure_env = os.environ.get("SPENDWISE_COOKIE_SECURE", "").strip().lower()
if cookie_secure_env in ("1", "true", "yes"):
    app.config["SESSION_COOKIE_SECURE"] = True
elif cookie_secure_env in ("0", "false", "no"):
    app.config["SESSION_COOKIE_SECURE"] = False
else:
    app.config["SESSION_COOKIE_SECURE"] = False


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def get_db_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def create_tables():
    connection = get_db_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    expense_columns = {
        row["name"] for row in connection.execute("PRAGMA table_info(expenses)").fetchall()
    }
    if not expense_columns:
        connection.execute("""
            CREATE TABLE expenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                amount REAL NOT NULL CHECK (amount > 0),
                category TEXT NOT NULL,
                date TEXT NOT NULL,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE
            )
        """)
    elif "user_id" not in expense_columns:
        connection.execute(
            "ALTER TABLE expenses ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE CASCADE"
        )

    settings_columns = {
        row["name"] for row in connection.execute("PRAGMA table_info(settings)").fetchall()
    }

    if settings_columns and "user_id" not in settings_columns:
        connection.execute("ALTER TABLE settings RENAME TO settings_legacy")

    connection.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            budget REAL NOT NULL DEFAULT 0
        )
    """)

    connection.commit()
    connection.close()


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Please log in first."}), 401
        return function(*args, **kwargs)
    return wrapper


def csrf_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        expected = session.get("csrf_token")
        provided = request.headers.get("X-CSRF-Token", "")
        if not expected or not provided or not secrets.compare_digest(expected, provided):
            return jsonify({"error": "Invalid or missing security token. Please refresh and try again."}), 403
        return function(*args, **kwargs)
    return wrapper


def public_user(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"]}


def sanitize_spreadsheet_cell(value):
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def fetch_user_expenses_filtered(user_id, args):
    search = str(args.get("search", "")).strip()
    category = str(args.get("category", "")).strip()
    from_date = str(args.get("from_date", "")).strip()
    to_date = str(args.get("to_date", "")).strip()

    query = (
        "SELECT name, category, date, amount FROM expenses "
        "WHERE user_id = ?"
    )
    params = [user_id]

    if search:
        query += " AND LOWER(name) LIKE ?"
        params.append(f"%{search.lower()}%")
    if category:
        query += " AND category = ?"
        params.append(category)
    if from_date and re.fullmatch(r"\d{4}-\d{2}-\d{2}", from_date):
        query += " AND date >= ?"
        params.append(from_date)
    if to_date and re.fullmatch(r"\d{4}-\d{2}-\d{2}", to_date):
        query += " AND date <= ?"
        params.append(to_date)

    query += " ORDER BY date DESC, id DESC"

    connection = get_db_connection()
    rows = connection.execute(query, params).fetchall()
    connection.close()
    return rows


@app.route("/")
def home():
    get_csrf_token()
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/api/csrf-token", methods=["GET"])
def api_csrf_token():
    return jsonify({"csrf_token": get_csrf_token()})


@app.route("/api/me", methods=["GET"])
def current_session():
    csrf_token = get_csrf_token()
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"user": None, "csrf_token": csrf_token})

    connection = get_db_connection()
    user = connection.execute(
        "SELECT id, name, email FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    connection.close()

    if not user:
        session.clear()
        return jsonify({"user": None, "csrf_token": get_csrf_token()})

    return jsonify({"user": public_user(user), "csrf_token": csrf_token})


@app.route("/api/register", methods=["POST"])
@csrf_required
def register():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not name or len(name) > 60:
        return jsonify({"error": "Enter a name between 1 and 60 characters."}), 400
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({"error": "Enter a valid email address."}), 400
    if not isinstance(password, str) or len(password) < 8:
        return jsonify({"error": "Password must contain at least 8 characters."}), 400

    connection = get_db_connection()
    try:
        cursor = connection.execute(
            "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
            (name, email, generate_password_hash(password))
        )
        user_id = cursor.lastrowid

        connection.execute(
            "UPDATE expenses SET user_id = ? WHERE user_id IS NULL", (user_id,)
        )

        legacy_budget = 0
        legacy_exists = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='settings_legacy'"
        ).fetchone()
        if legacy_exists:
            old_row = connection.execute(
                "SELECT budget FROM settings_legacy WHERE id = 1"
            ).fetchone()
            if old_row:
                legacy_budget = float(old_row["budget"] or 0)
            connection.execute("DROP TABLE settings_legacy")

        connection.execute(
            "INSERT INTO settings (user_id, budget) VALUES (?, ?)",
            (user_id, legacy_budget)
        )
        connection.commit()

        user = connection.execute(
            "SELECT id, name, email FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    except sqlite3.IntegrityError:
        connection.rollback()
        connection.close()
        return jsonify({"error": "An account with this email already exists."}), 409

    connection.close()
    session.clear()
    session["user_id"] = user_id
    csrf_token = get_csrf_token()
    return jsonify({
        "message": "Account created successfully.",
        "user": public_user(user),
        "csrf_token": csrf_token
    }), 201


@app.route("/api/login", methods=["POST"])
@csrf_required
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    connection = get_db_connection()
    user = connection.execute(
        "SELECT id, name, email, password_hash FROM users WHERE email = ?",
        (email,)
    ).fetchone()
    connection.close()

    if not user or not isinstance(password, str) or not check_password_hash(
        user["password_hash"], password
    ):
        return jsonify({"error": "Email or password is incorrect."}), 401

    session.clear()
    session["user_id"] = user["id"]
    csrf_token = get_csrf_token()
    return jsonify({
        "message": "Login successful.",
        "user": public_user(user),
        "csrf_token": csrf_token
    })


@app.route("/api/logout", methods=["POST"])
@csrf_required
def logout():
    session.clear()
    return jsonify({"message": "Logged out successfully.", "csrf_token": get_csrf_token()})


@app.route("/api/profile", methods=["PUT"])
@login_required
@csrf_required
def update_profile():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()

    if not name or len(name) > 60:
        return jsonify({"error": "Enter a name between 1 and 60 characters."}), 400
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({"error": "Enter a valid email address."}), 400

    connection = get_db_connection()
    try:
        connection.execute(
            "UPDATE users SET name = ?, email = ? WHERE id = ?",
            (name, email, session["user_id"])
        )
        connection.commit()
        user = connection.execute(
            "SELECT id, name, email FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
    except sqlite3.IntegrityError:
        connection.rollback()
        connection.close()
        return jsonify({"error": "That email address is already in use."}), 409

    connection.close()
    return jsonify({"message": "Profile updated successfully.", "user": public_user(user)})


@app.route("/api/change-password", methods=["PUT"])
@login_required
@csrf_required
def change_password():
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password", "")
    new_password = data.get("new_password", "")

    if not isinstance(current_password, str) or not current_password:
        return jsonify({"error": "Enter your current password."}), 400
    if not isinstance(new_password, str) or len(new_password) < 8:
        return jsonify({"error": "New password must contain at least 8 characters."}), 400

    connection = get_db_connection()
    user = connection.execute(
        "SELECT id, password_hash FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()

    if not user or not check_password_hash(user["password_hash"], current_password):
        connection.close()
        return jsonify({"error": "Current password is incorrect."}), 401

    connection.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), session["user_id"])
    )
    connection.commit()
    connection.close()
    return jsonify({"message": "Password changed successfully."})


@app.route("/api/dashboard-data", methods=["GET"])
@login_required
def dashboard_data():
    user_id = session["user_id"]
    connection = get_db_connection()

    budget_row = connection.execute(
        "SELECT budget FROM settings WHERE user_id = ?", (user_id,)
    ).fetchone()
    rows = connection.execute(
        "SELECT id, name, amount, category, date FROM expenses "
        "WHERE user_id = ? ORDER BY date DESC, id DESC",
        (user_id,)
    ).fetchall()

    connection.close()
    return jsonify({
        "budget": float(budget_row["budget"]) if budget_row else 0,
        "expenses": [dict(row) for row in rows]
    })


@app.route("/api/export/csv", methods=["GET"])
@login_required
def export_expenses_csv():
    rows = fetch_user_expenses_filtered(session["user_id"], request.args)

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Expense Name", "Category", "Date", "Amount"])

    for row in rows:
        writer.writerow([
            sanitize_spreadsheet_cell(row["name"]),
            sanitize_spreadsheet_cell(row["category"]),
            sanitize_spreadsheet_cell(row["date"]),
            f"{float(row['amount']):.2f}",
        ])

    csv_data = buffer.getvalue()
    return Response(
        csv_data,
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="spendwise_expenses.csv"'
        },
    )


@app.route("/api/export/xlsx", methods=["GET"])
@login_required
def export_expenses_xlsx():
    rows = fetch_user_expenses_filtered(session["user_id"], request.args)

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Expenses"

    headers = ["Expense Name", "Category", "Date", "Amount"]
    sheet.append(headers)
    for cell in sheet[1]:
        cell.font = Font(bold=True)

    for row in rows:
        sheet.append([
            sanitize_spreadsheet_cell(row["name"]),
            sanitize_spreadsheet_cell(row["category"]),
            sanitize_spreadsheet_cell(row["date"]),
            round(float(row["amount"]), 2),
        ])

    sheet.column_dimensions["A"].width = 32
    sheet.column_dimensions["B"].width = 20
    sheet.column_dimensions["C"].width = 15
    sheet.column_dimensions["D"].width = 14

    buffer = io.BytesIO()
    workbook.save(buffer)
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="spendwise_expenses.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )


@app.route("/api/budget", methods=["PUT"])
@login_required
@csrf_required
def update_budget():
    data = request.get_json(silent=True) or {}
    try:
        amount = float(data.get("amount"))
        if amount < 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({"error": "Enter a valid non-negative budget."}), 400

    connection = get_db_connection()
    connection.execute(
        "INSERT INTO settings (user_id, budget) VALUES (?, ?) "
        "ON CONFLICT(user_id) DO UPDATE SET budget = excluded.budget",
        (session["user_id"], amount)
    )
    connection.commit()
    connection.close()
    return jsonify({"message": "Budget updated successfully.", "budget": amount})


@app.route("/api/expenses", methods=["POST"])
@login_required
@csrf_required
def add_expense():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    category = str(data.get("category", "")).strip()
    date = str(data.get("date", "")).strip()
    amount = data.get("amount")

    if not name or not category or not date or amount is None:
        return jsonify({"error": "All expense fields are required."}), 400
    if len(name) > 60 or len(category) > 40:
        return jsonify({"error": "Expense name or category is too long."}), 400
    try:
        amount = float(amount)
        if amount <= 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({"error": "Amount must be a positive number."}), 400
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        return jsonify({"error": "Date must use YYYY-MM-DD format."}), 400

    connection = get_db_connection()
    cursor = connection.execute(
        "INSERT INTO expenses (name, amount, category, date, user_id) VALUES (?, ?, ?, ?, ?)",
        (name, amount, category, date, session["user_id"])
    )
    expense_id = cursor.lastrowid
    connection.commit()
    connection.close()
    return jsonify({"message": "Expense added successfully.", "id": expense_id}), 201


@app.route("/api/expenses/<int:expense_id>", methods=["DELETE"])
@login_required
@csrf_required
def delete_expense(expense_id):
    connection = get_db_connection()
    cursor = connection.execute(
        "DELETE FROM expenses WHERE id = ? AND user_id = ?",
        (expense_id, session["user_id"])
    )
    connection.commit()
    connection.close()

    if cursor.rowcount == 0:
        return jsonify({"error": "Expense not found."}), 404
    return jsonify({"message": "Expense deleted successfully."})


# Ensure tables exist when launched by Gunicorn/WSGI (not just __main__).
create_tables()

if __name__ == "__main__":
    debug_mode = os.environ.get("SPENDWISE_DEBUG", "").strip().lower() in ("1", "true", "yes")
    app.run(debug=debug_mode)