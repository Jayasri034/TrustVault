import os
import uuid

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, send_file, abort
)
from flask_login import (
    LoginManager, login_user, logout_user,
    login_required, current_user
)
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv
from werkzeug.utils import secure_filename

from models import db, User, Document, Share, AuditLog

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
    "DATABASE_URL", "sqlite:///trustvault.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.getenv("COOKIE_SECURE", "false").lower() == "true"
)

csrf = CSRFProtect(app)
db.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

ALLOWED_EXTENSIONS = {
    "pdf", "txt", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx",
    "png", "jpg", "jpeg"
}


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def record_activity(action, document_id=None, details=""):
    log = AuditLog(
        actor_id=current_user.id if current_user.is_authenticated else None,
        document_id=document_id,
        action=action,
        details=details
    )
    db.session.add(log)
    db.session.commit()


def get_accessible_document(document_id):
    document = db.session.get(Document, document_id)

    if not document:
        abort(404)

    if document.owner_id == current_user.id:
        return document, "owner"

    share = Share.query.filter_by(
        document_id=document.id,
        recipient_id=current_user.id,
        revoked=False
    ).first()

    if not share:
        abort(403)

    return document, share.permission


@app.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or len(password) < 8:
            flash("Enter all details. Password must be at least 8 characters.")
            return redirect(url_for("register"))

        if User.query.filter(
            (User.username == username) | (User.email == email)
        ).first():
            flash("Username or email already exists.")
            return redirect(url_for("register"))

        user = User(username=username, email=email)
        user.set_password(password)

        db.session.add(user)
        db.session.commit()

        flash("Account created. Please log in.")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            login_user(user)
            record_activity("LOGIN", details="User logged in")
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    record_activity("LOGOUT", details="User logged out")
    logout_user()
    flash("You have logged out.")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    documents = Document.query.filter_by(
        owner_id=current_user.id
    ).order_by(Document.uploaded_at.desc()).all()

    received = Share.query.filter_by(
        recipient_id=current_user.id,
        revoked=False
    ).order_by(Share.shared_at.desc()).all()

    return render_template(
        "dashboard.html",
        documents=documents,
        received=received
    )


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        file = request.files.get("document")

        if not file or not file.filename:
            flash("Please select a document.")
            return redirect(url_for("upload"))

        safe_name = secure_filename(file.filename)

        if not safe_name or not allowed_file(safe_name):
            flash("This file type is not allowed.")
            return redirect(url_for("upload"))

        stored_name = uuid.uuid4().hex

        document = Document(
            original_name=safe_name,
            stored_name=stored_name,
            owner_id=current_user.id
        )

        file.save(os.path.join(UPLOAD_DIR, stored_name))

        try:
            db.session.add(document)
            db.session.commit()
            record_activity(
                "UPLOAD",
                document.id,
                "Uploaded " + safe_name
            )
        except Exception:
            db.session.rollback()
            path = os.path.join(UPLOAD_DIR, stored_name)
            if os.path.exists(path):
                os.remove(path)
            raise

        flash("Document uploaded successfully.")
        return redirect(url_for("dashboard"))

    return render_template("upload.html")


@app.route("/share/<int:document_id>", methods=["GET", "POST"])
@login_required
def share_document(document_id):
    document = Document.query.filter_by(
        id=document_id,
        owner_id=current_user.id
    ).first_or_404()

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        permission = request.form.get("permission", "")

        if permission not in ("view", "download"):
            flash("Select a valid permission.")
            return redirect(url_for("share_document", document_id=document.id))

        recipient = User.query.filter_by(email=email).first()

        if not recipient:
            flash("Recipient account was not found.")
        elif recipient.id == current_user.id:
            flash("You cannot share a document with yourself.")
        else:
            existing = Share.query.filter_by(
                document_id=document.id,
                recipient_id=recipient.id
            ).first()

            if existing and not existing.revoked:
                existing.permission = permission
                existing.shared_at = db.func.now()
            elif existing:
                existing.revoked = False
                existing.permission = permission
            else:
                db.session.add(Share(
                    document_id=document.id,
                    recipient_id=recipient.id,
                    permission=permission
                ))

            db.session.commit()
            record_activity(
                "SHARE",
                document.id,
                "Shared with " + recipient.email
            )
            flash("Document shared successfully.")

        return redirect(url_for("dashboard"))

    return render_template("share.html", document=document)


@app.route("/view/<int:document_id>")
@login_required
def view_document(document_id):
    document, permission = get_accessible_document(document_id)

    path = os.path.join(UPLOAD_DIR, document.stored_name)

    if not os.path.isfile(path):
        abort(404)

    record_activity("VIEW", document.id, "Document viewed")

    return send_file(
        path,
        as_attachment=False,
        download_name=document.original_name
    )


@app.route("/download/<int:document_id>")
@login_required
def download_document(document_id):
    document, permission = get_accessible_document(document_id)

    if permission == "view":
        abort(403)

    path = os.path.join(UPLOAD_DIR, document.stored_name)

    if not os.path.isfile(path):
        abort(404)

    record_activity("DOWNLOAD", document.id, "Document downloaded")

    return send_file(
        path,
        as_attachment=True,
        download_name=document.original_name
    )


@app.route("/revoke/<int:share_id>", methods=["POST"])
@login_required
def revoke_share(share_id):
    share = Share.query.join(Document).filter(
        Share.id == share_id,
        Document.owner_id == current_user.id
    ).first_or_404()

    if not share.revoked:
        share.revoked = True
        db.session.commit()
        record_activity(
            "REVOKE",
            share.document_id,
            "Access revoked"
        )
        flash("Access revoked successfully.")
    else:
        flash("Access was already revoked.")

    return redirect(url_for("dashboard"))


@app.route("/audit")
@login_required
def audit():
    owned_ids = db.session.query(Document.id).filter_by(
        owner_id=current_user.id
    )

    received_ids = db.session.query(Share.document_id).filter_by(
        recipient_id=current_user.id
    )

    logs = AuditLog.query.filter(
        (AuditLog.actor_id == current_user.id)
        | (AuditLog.document_id.in_(owned_ids))
        | (AuditLog.document_id.in_(received_ids))
    ).order_by(AuditLog.created_at.desc()).limit(200).all()

    return render_template("audit.html", logs=logs)


@app.errorhandler(403)
def forbidden(error):
    return "Access denied. You do not have permission.", 403


@app.errorhandler(404)
def not_found(error):
    return "The requested resource was not found.", 404


@app.errorhandler(413)
def too_large(error):
    return "File size exceeds the 10 MB limit.", 413


with app.app_context():
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is missing from .env")
    db.create_all()


if __name__ == "__main__":
    app.run(debug=False)
