import os
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
import jwt

from flask import (
    Flask, request, redirect, url_for,
    render_template_string, make_response,
    flash, g
)
from flask_wtf.csrf import CSRFProtect
from markupsafe import Markup


# --------------------------------
# 1. APPLICATION CONFIGURATION
# --------------------------------

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET",
    "development-secret-change-this"
)

JWT_SECRET = os.environ.get(
    "JWT_SECRET",
    "development-jwt-secret-change-this"
)

DB_PATH = "users.db"

app.config["JWT_COOKIE_SECURE"] = False
# False is for localhost development.
# Use True when deploying with HTTPS.

CSRFProtect(app)


# --------------------------------
# 2. DATABASE SETUP
# --------------------------------

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


initialize_database()


# --------------------------------
# 3. HTML PAGE DESIGN
# --------------------------------

LAYOUT = """
<!DOCTYPE html>
<html>
<head>
    <title>{{ title }}</title>

    <style>
        body {
            font-family: Arial;
            background: #eef2f7;
            text-align: center;
            padding: 60px 15px;
        }

        .container {
            background: white;
            max-width: 400px;
            margin: auto;
            padding: 30px;
            border-radius: 12px;
        }

        input {
            width: 90%;
            padding: 12px;
            margin: 10px;
        }

        button {
            background: #2563eb;
            color: white;
            padding: 12px 25px;
            border: none;
            cursor: pointer;
            border-radius: 5px;
        }

        a {
            color: #2563eb;
        }

        .message {
            color: #d00;
        }
    </style>
</head>

<body>
    <div class="container">
        {{ content }}
    </div>
</body>
</html>
"""


def show_page(title, template, **data):
    content = render_template_string(template, **data)

    return render_template_string(
        LAYOUT,
        title=title,
        content=Markup(content)
    )


# --------------------------------
# 4. JWT TOKEN GENERATION
# --------------------------------

def generate_token(user_id):

    payload = {
        "sub": str(user_id),
        "exp": datetime.now(timezone.utc)
               + timedelta(hours=1)
    }

    token = jwt.encode(
        payload,
        JWT_SECRET,
        algorithm="HS256"
    )

    return token


# --------------------------------
# 5. AUTHENTICATION CHECK
# --------------------------------

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        token = request.cookies.get("access_token")

        if not token:
            flash("Please log in first.")
            return redirect(url_for("login"))

        try:
            payload = jwt.decode(
                token,
                JWT_SECRET,
                algorithms=["HS256"]
            )

            user_id = int(payload["sub"])

            conn = get_connection()

            user = conn.execute(
                "SELECT id, username, email FROM users WHERE id = ?",
                (user_id,)
            ).fetchone()

            conn.close()

            if user is None:
                raise jwt.InvalidTokenError()

            g.current_user = user

        except (jwt.InvalidTokenError, ValueError, KeyError):
            flash("Your session is invalid or expired.")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# --------------------------------
# 6. USER REGISTRATION
# --------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("All fields are required.")

        elif len(password.encode("utf-8")) < 8:
            flash("Password must contain at least 8 bytes.")

        elif len(password.encode("utf-8")) > 72:
            flash("Password is too long.")

        elif "@" not in email:
            flash("Enter a valid email address.")

        else:

            hashed_password = bcrypt.hashpw(
                password.encode("utf-8"),
                bcrypt.gensalt()
            )

            conn = get_connection()

            try:
                conn.execute("""
                    INSERT INTO users
                    (username, email, password)
                    VALUES (?, ?, ?)
                """, (
                    username,
                    email,
                    hashed_password.decode("utf-8")
                ))

                conn.commit()

                flash("Registration successful! Please log in.")
                conn.close()

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                conn.close()
                flash("Registration could not be completed.")

    return show_page(
        "Register",
        """
        <h2>Create Account</h2>

        {% for message in get_flashed_messages() %}
            <p class="message">{{ message }}</p>
        {% endfor %}

        <form method="POST">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <input name="username"
                   placeholder="Username" required>

            <input name="email" type="email"
                   placeholder="Email" required>

            <input name="password" type="password"
                   placeholder="Password (8+ characters)" required>

            <button type="submit">Register</button>
        </form>

        <p>Already registered?
        <a href="/login">Login here</a></p>
        """
    )


# --------------------------------
# 7. USER LOGIN
# --------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_connection()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        if user and bcrypt.checkpw(
            password.encode("utf-8"),
            user["password"].encode("utf-8")
        ):

            token = generate_token(user["id"])

            response = make_response(
                redirect(url_for("dashboard"))
            )

            response.set_cookie(
                "access_token",
                token,
                httponly=True,
                secure=app.config["JWT_COOKIE_SECURE"],
                samesite="Lax",
                max_age=3600
            )

            return response

        flash("Incorrect email or password.")

    return show_page(
        "Login",
        """
        <h2>User Login</h2>

        {% for message in get_flashed_messages() %}
            <p class="message">{{ message }}</p>
        {% endfor %}

        <form method="POST">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <input name="email" type="email"
                   placeholder="Email" required>

            <input name="password" type="password"
                   placeholder="Password" required>

            <button type="submit">Login</button>
        </form>

        <p>New user?
        <a href="/register">Create account</a></p>
        """
    )


# --------------------------------
# 8. USER DASHBOARD
# --------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    return show_page(
        "Dashboard",
        """
        <h1>Welcome!</h1>

        <h3>Hello, {{ username }}</h3>

        <p>You have successfully logged in.</p>

        <p>Your account is protected by JWT authentication.</p>

        <form method="POST" action="/logout">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <button type="submit">Logout</button>
        </form>
        """,
        username=g.current_user["username"]
    )


# --------------------------------
# 9. USER LOGOUT
# --------------------------------

@app.route("/logout", methods=["POST"])
def logout():

    response = make_response(
        redirect(url_for("login"))
    )

    response.delete_cookie(
        "access_token",
        path="/",
        samesite="Lax"
    )

    flash("You have successfully logged out.")

    return response


# --------------------------------
# 10. RUN APPLICATION
# --------------------------------

if __name__ == "__main__":

    app.run(
        debug=True,
        host="0.0.0.0",
        port=5000
    )
