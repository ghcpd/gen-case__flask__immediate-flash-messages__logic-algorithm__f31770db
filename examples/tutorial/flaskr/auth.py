import functools
import re

from flask import Blueprint
from flask import flash
from flask import g
from flask import redirect
from flask import render_template
from flask import request
from flask import session
from flask import url_for
from werkzeug.security import check_password_hash
from werkzeug.security import generate_password_hash

from .db import get_db

bp = Blueprint("auth", __name__, url_prefix="/auth")

#: Minimum password length for registration.
MIN_PASSWORD_LENGTH = 8

#: Maximum username length for registration.
MAX_USERNAME_LENGTH = 64


def _validate_password(password):
    """Validate password strength during registration.

    Returns a list of error messages, empty if the password is valid.
    Checks for minimum length and requires at least one letter and one digit.
    """
    errors = []

    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )

    if not re.search(r"[A-Za-z]", password):
        errors.append("Password must contain at least one letter.")

    if not re.search(r"\d", password):
        errors.append("Password must contain at least one digit.")

    return errors


def _validate_username(username):
    """Validate username format during registration.

    Returns an error message string, or None if the username is valid.
    Checks for length constraints and allowed characters.
    """
    if not username:
        return "Username is required."

    if len(username) > MAX_USERNAME_LENGTH:
        return f"Username must be at most {MAX_USERNAME_LENGTH} characters long."

    if not re.match(r"^[A-Za-z0-9_]+$", username):
        return "Username must contain only letters, numbers, and underscores."

    return None


def login_required(view):
    """View decorator that redirects anonymous users to the login page.

    Saves the current request URL in the session so that the user can be
    redirected back after logging in.
    """

    @functools.wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            # Save the intended destination so login can redirect back.
            session["_next"] = request.url
            return redirect(url_for("auth.login"))

        return view(**kwargs)

    return wrapped_view


@bp.before_app_request
def load_logged_in_user():
    """If a user id is stored in the session, load the user object from
    the database into ``g.user``."""
    user_id = session.get("user_id")

    if user_id is None:
        g.user = None
    else:
        g.user = (
            get_db().execute("SELECT * FROM user WHERE id = ?", (user_id,)).fetchone()
        )


@bp.route("/register", methods=("GET", "POST"))
def register():
    """Register a new user.

    Validates that the username is not already taken and that the
    password meets strength requirements. Hashes the password for
    security.
    """
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        errors = []

        # Validate username.
        username_error = _validate_username(username)
        if username_error is not None:
            errors.append(username_error)

        # Validate password.
        if not password:
            errors.append("Password is required.")
        else:
            errors.extend(_validate_password(password))

        if not errors:
            try:
                db.execute(
                    "INSERT INTO user (username, password) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                db.commit()
            except db.IntegrityError:
                # The username was already taken, which caused the
                # commit to fail. Show a validation error.
                errors.append(f"User {username} is already registered.")
            else:
                # Success, go to the login page.
                return redirect(url_for("auth.login"))

        for error in errors:
            flash(error, "error")

    return render_template("auth/register.html")


@bp.route("/login", methods=("GET", "POST"))
def login():
    """Log in a registered user by adding the user id to the session.

    After successful login, redirects to the originally requested URL
    (saved in the session by :func:`login_required`) or to the index.
    """
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        error = None
        user = db.execute(
            "SELECT * FROM user WHERE username = ?", (username,)
        ).fetchone()

        if user is None:
            error = "Incorrect username."
        elif not check_password_hash(user["password"], password):
            error = "Incorrect password."

        if error is None:
            # Retrieve the intended destination before clearing the session.
            next_url = session.get("_next")
            # Store the user id in a new session and return to the index.
            session.clear()
            session["user_id"] = user["id"]
            return redirect(next_url or url_for("index"))

        flash(error, "error")

    return render_template("auth/login.html")


@bp.route("/logout")
def logout():
    """Clear the current session, including the stored user id."""
    session.clear()
    return redirect(url_for("index"))
