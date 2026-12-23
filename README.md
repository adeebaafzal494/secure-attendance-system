# Secure Student Attendance Management System

A security focused web application for managing student attendance, built for the
Information Security course (BSCS - VIII) at the Institute of Space Technology, KICSIT Kahuta Campus.

**Team:** Adeeba Afzal, Hifza Bibi, Zoya Gul
**Submitted to:** Dr. Altaf Hussain

## Features

- Three roles: Admin, Teacher, Student (role based access control)
- Teachers mark, update and delete attendance for their own courses
- Students view their own attendance and percentage
- Admin manages users and courses, resets passwords and checks record integrity
- Forgot password requests with a one-time temporary password
- Audit log of all important actions

## Security Features

- Salted password hashing
- Parameterized SQL queries (SQL injection protection)
- AES encryption (Fernet) for phone numbers
- HMAC-SHA256 integrity check for every attendance record (tamper detection)
- Tamper proof audit log (database triggers)
- Least privilege: read-only database connection for students and a restricted view
- Account lockout after 3 failed logins
- CSRF protection, XSS protection and HttpOnly cookies

## Technologies

Python, Flask, SQLite, HTML, CSS, Jinja2, cryptography, Werkzeug

## How to Run

1. Install Python 3, then install the libraries:
   ```
   pip install -r requirements.txt
   ```
2. Open the `backend` folder and start the app:
   ```
   cd backend
   python app.py
   ```
3. Open `http://127.0.0.1:5000` in your browser.
4. Login as Admin: `admin@uni.edu` / `Admin@123`, then create teachers, students and courses.

## Project Structure

- `backend/app.py`: pages and logic
- `backend/database.py`: tables, view and triggers
- `backend/security.py`: hashing, encryption, logging and access control
- `frontend/templates/`: HTML pages
- `frontend/static/`: CSS

## Note

Academic project. It runs on the Flask development server; a real deployment would need HTTPS and a production server.
