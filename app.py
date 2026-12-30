import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "db.sqlite")

DEPARTMENTS = ["CSE", "ISE", "AIML", "ECE", "EEE", "ME", "CV"]
SEMESTERS = list(range(1, 9))
PER_PAGE = 8

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


# ---------- Database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'user'))
        );
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usn TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            department TEXT NOT NULL,
            semester INTEGER NOT NULL CHECK (semester BETWEEN 1 AND 8),
            email TEXT,
            phone TEXT
        );
    """)

    # Seed only a brand-new database
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        for username, password, role in [("admin", "admin123", "admin"),
                                         ("user", "user123", "user")]:
            db.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), role))

        names = ["Aarav", "Diya", "Rohan", "Sneha", "Kiran", "Ananya",
                 "Vikram", "Pooja", "Rahul", "Meera", "Arjun", "Nisha",
                 "Suresh", "Kavya", "Manoj", "Priya", "Tejas", "Shreya",
                 "Naveen", "Divya", "Akash", "Isha", "Varun", "Lakshmi"]
        for i, name in enumerate(names, start=1):
            dept = DEPARTMENTS[i % len(DEPARTMENTS)]
            db.execute(
                "INSERT INTO students (usn, name, department, semester, email, phone) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (f"1AB23{dept[:2]}{i:03d}", name, dept, (i % 8) + 1,
                 f"{name.lower()}@college.edu", f"90000{i:05d}"))
    db.commit()
    db.close()


# ---------- Security ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf():
    if request.method == "POST":
        token = session.get("csrf", "")
        sent = request.form.get("csrf_token", "")
        if not token or not secrets.compare_digest(token.encode(), sent.encode()):
            abort(400, "Invalid or expired form. Reload the page and try again.")


@app.context_processor
def inject_globals():
    return dict(csrf_token=csrf_token, departments=DEPARTMENTS,
                semesters=SEMESTERS)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("view_students"))
        return view(*args, **kwargs)
    return wrapped


# ---------- Helpers ----------
def read_student_form():
    f = request.form
    data = {
        "usn": f.get("usn", "").strip().upper(),
        "name": f.get("name", "").strip(),
        "department": f.get("department", ""),
        "semester": f.get("semester", type=int),
        "email": f.get("email", "").strip(),
        "phone": f.get("phone", "").strip(),
    }
    errors = []
    if not re.fullmatch(r"[A-Z0-9]{6,15}", data["usn"]):
        errors.append("USN must be 6-15 letters or digits.")
    if not 2 <= len(data["name"]) <= 80:
        errors.append("Name must be 2-80 characters.")
    if data["department"] not in DEPARTMENTS:
        errors.append("Select a valid department.")
    if data["semester"] not in SEMESTERS:
        errors.append("Select a valid semester.")
    if data["email"] and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", data["email"]):
        errors.append("Enter a valid email address.")
    if data["phone"] and not re.fullmatch(r"\d{10}", data["phone"]):
        errors.append("Phone must be exactly 10 digits.")
    return data, errors


def get_student(student_id):
    row = get_db().execute("SELECT * FROM students WHERE id = ?",
                           (student_id,)).fetchone()
    if row is None:
        abort(404)
    return row


# ---------- Routes ----------
@app.route("/")
def home():
    return render_template("home.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        user = get_db().execute("SELECT * FROM users WHERE username = ?",
                                (username,)).fetchone()
        if user and check_password_hash(user["password"],
                                        request.form.get("password", "")):
            session.clear()
            session["user"] = user["username"]
            session["role"] = user["role"]
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("home"))


@app.route("/dashboard")
@login_required
def dashboard():
    rows = get_db().execute(
        "SELECT department, semester, COUNT(*) AS n FROM students "
        "GROUP BY department, semester").fetchall()

    matrix = {d: {s: 0 for s in SEMESTERS} for d in DEPARTMENTS}
    for row in rows:
        if row["department"] in matrix:
            matrix[row["department"]][row["semester"]] = row["n"]

    dept_counts = [sum(matrix[d].values()) for d in DEPARTMENTS]
    sem_counts = [sum(matrix[d][s] for d in DEPARTMENTS) for s in SEMESTERS]
    total = sum(dept_counts)

    return render_template(
        "dashboard.html", total=total, matrix=matrix,
        dept_counts=dept_counts, sem_counts=sem_counts,
        active_depts=sum(1 for n in dept_counts if n),
        active_sems=sum(1 for n in sem_counts if n),
        top_dept=DEPARTMENTS[dept_counts.index(max(dept_counts))] if total else "-")


@app.route("/students")
@login_required
def view_students():
    q = request.args.get("q", "").strip()
    department = request.args.get("department", "")
    semester = request.args.get("semester", type=int)
    page = request.args.get("page", 1, type=int)

    clauses, params = [], []
    if q:
        safe = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("(name LIKE ? ESCAPE '\\' OR usn LIKE ? ESCAPE '\\')")
        params += [f"%{safe}%"] * 2
    if department in DEPARTMENTS:
        clauses.append("department = ?")
        params.append(department)
    if semester in SEMESTERS:
        clauses.append("semester = ?")
        params.append(semester)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""

    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students" + where, params).fetchone()[0]
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(max(page, 1), pages)
    students = db.execute(
        "SELECT * FROM students" + where + " ORDER BY usn LIMIT ? OFFSET ?",
        params + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()

    return render_template("view.html", students=students, total=total,
                           page=page, pages=pages, q=q,
                           department=department, semester=semester)


@app.route("/students/add", methods=["GET", "POST"])
@admin_required
def add_student():
    data = {}
    if request.method == "POST":
        data, errors = read_student_form()
        if not errors:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO students (usn, name, department, semester, email, phone) "
                    "VALUES (:usn, :name, :department, :semester, :email, :phone)", data)
                db.commit()
                flash("Student added successfully.", "success")
                return redirect(url_for("view_students"))
            except sqlite3.IntegrityError:
                errors.append("A student with this USN already exists.")
        for error in errors:
            flash(error, "danger")
    return render_template("add.html", student=data)


@app.route("/students/<int:student_id>/edit", methods=["GET", "POST"])
@admin_required
def update_student(student_id):
    student = get_student(student_id)
    if request.method == "POST":
        data, errors = read_student_form()
        if not errors:
            try:
                db = get_db()
                db.execute(
                    "UPDATE students SET usn=:usn, name=:name, department=:department, "
                    "semester=:semester, email=:email, phone=:phone WHERE id=:id",
                    {**data, "id": student_id})
                db.commit()
                flash("Student updated successfully.", "success")
                return redirect(url_for("view_students"))
            except sqlite3.IntegrityError:
                errors.append("A student with this USN already exists.")
        for error in errors:
            flash(error, "danger")
        student = data
    return render_template("update.html", student=student)


@app.route("/students/<int:student_id>/delete", methods=["GET", "POST"])
@admin_required
def delete_student(student_id):
    student = get_student(student_id)
    if request.method == "POST":
        db = get_db()
        db.execute("DELETE FROM students WHERE id = ?", (student_id,))
        db.commit()
        flash(f"{student['name']} was deleted.", "success")
        return redirect(url_for("view_students"))
    return render_template("delete.html", student=student)


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")