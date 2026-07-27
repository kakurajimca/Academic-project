from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import os
from utils import encrypt_file, decrypt_file
from Crypto.Random import get_random_bytes
from datetime import timedelta

app = Flask(__name__)

# ---------------- CONFIG ----------------
UPLOAD_FOLDER = 'uploads'
ENCRYPTED_FOLDER = 'encrypted'
DECRYPTED_FOLDER = 'decrypted'

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['ENCRYPTED_FOLDER'] = ENCRYPTED_FOLDER
app.config['DECRYPTED_FOLDER'] = DECRYPTED_FOLDER

app.secret_key = "supersecretkey"
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=10)

# ---------------- DATABASE ----------------
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ---------------- MODELS ----------------

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150))
    phone = db.Column(db.String(20))
    role = db.Column(db.String(20), default='user')
    password = db.Column(db.String(200), nullable=False)


class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), nullable=False)
    original_filename = db.Column(db.String(300), nullable=False)
    encrypted_filename = db.Column(db.String(300), nullable=False)
    key = db.Column(db.LargeBinary, nullable=False)


# ✅ LOG MODEL ADDED
class Log(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150))
    action = db.Column(db.String(100))
    filename = db.Column(db.String(300))


# ---------------- ROUTES ----------------

@app.route('/')
def home():
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        phone = request.form['phone']
        password = request.form['password']

        if User.query.filter_by(username=username).first():
            flash("Username already exists!", "danger")
            return redirect(url_for('register'))

        hashed_password = generate_password_hash(password)

        db.session.add(User(
            username=username,
            email=email,
            phone=phone,
            password=hashed_password
        ))
        db.session.commit()

        flash("Registration successful!", "success")
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form['username']).first()

        if not user or not check_password_hash(user.password, request.form['password']):
            flash("Invalid login credentials!", "danger")
            return redirect(url_for('login'))

        session['user'] = user.username
        session['role'] = user.role
        session.permanent = True

        # ✅ LOG LOGIN
        db.session.add(Log(username=user.username, action="Login", filename="-"))
        db.session.commit()

        return redirect(url_for('dashboard'))

    return render_template('login.html')


@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))

    msg = None

    if request.method == 'POST':
        file = request.files['file']
        action = request.form['action']

        if not file:
            msg = "No file selected"

        elif action == 'encrypt':
            filename = file.filename
            input_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(input_path)

            key = get_random_bytes(16)
            encrypted_filename = filename + ".enc"
            output_path = os.path.join(app.config['ENCRYPTED_FOLDER'], encrypted_filename)

            encrypt_file(input_path, output_path, key)

            db.session.add(File(
                username=session['user'],
                original_filename=filename,
                encrypted_filename=encrypted_filename,
                key=key
            ))

            # ✅ LOG ENCRYPT
            db.session.add(Log(username=session['user'], action="Encrypt", filename=filename))

            db.session.commit()

            msg = "File Encrypted & Key Stored Successfully"

        elif action == 'decrypt':
            encrypted_filename = file.filename
            encrypted_path = os.path.join(app.config['ENCRYPTED_FOLDER'], encrypted_filename)

            record = File.query.filter_by(
                username=session['user'],
                encrypted_filename=encrypted_filename
            ).first()

            if not record:
                msg = "Key not found for this file"
            else:
                output_filename = encrypted_filename.replace(".enc", "")
                output_path = os.path.join(app.config['DECRYPTED_FOLDER'], output_filename)

                decrypt_file(encrypted_path, output_path, record.key)

                # ✅ LOG DECRYPT
                db.session.add(Log(username=session['user'], action="Decrypt", filename=encrypted_filename))
                db.session.commit()

                return send_file(output_path, as_attachment=True)

    # Stats + File History
    total_files = File.query.filter_by(username=session['user']).count()
    total_encrypted = File.query.filter_by(username=session['user']).count()
    total_decrypted = len(os.listdir(app.config['DECRYPTED_FOLDER']))
    files = File.query.filter_by(username=session['user']).all()

    return render_template(
        'dashboard.html',
        username=session['user'],
        msg=msg,
        total_files=total_files,
        total_encrypted=total_encrypted,
        total_decrypted=total_decrypted,
        files=files
    )


# USERS FEATURE
@app.route('/users')
def users():
    if 'user' not in session or session.get('role') != 'admin':
        return "Access Denied"

    users = User.query.all()
    return render_template('users.html', users=users)


@app.route('/delete_user/<int:id>')
def delete_user(id):
    if session.get('role') != 'admin':
        return "Access Denied"

    user = User.query.get(id)
    if user:
        db.session.delete(user)
        db.session.commit()

    return redirect(url_for('users'))


# DOWNLOAD FEATURE
@app.route('/download/<filename>')
def download(filename):
    path = os.path.join(app.config['ENCRYPTED_FOLDER'], filename)
    return send_file(path, as_attachment=True)


# PROFILE ROUTE
@app.route('/profile')
def profile():
    if 'user' not in session:
        return redirect(url_for('login'))

    user = User.query.filter_by(username=session['user']).first()
    return render_template('profile.html', user=user)


# ✅ LOGS ROUTE (FULL WORKING)
@app.route('/logs')
def logs():
    if session.get('role') != 'admin':
        return "Access Denied"

    logs = Log.query.all()
    return render_template('logs.html', logs=logs)


@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))


# ---------------- RUN ----------------
if __name__ == '__main__':
    os.makedirs('uploads', exist_ok=True)
    os.makedirs('encrypted', exist_ok=True)
    os.makedirs('decrypted', exist_ok=True)

    with app.app_context():
        db.create_all()

    app.run(debug=True)