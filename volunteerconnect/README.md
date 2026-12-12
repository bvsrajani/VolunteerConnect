# VolunteerConnect – NGO Management System

Multi-NGO volunteer management: Flask + SQLite + HTML/CSS/JS + Chart.js + python-qrcode.
The database starts empty. Nothing is pre-filled; every number comes from registered NGOs and volunteers.

## Run
    pip install -r requirements.txt
    python app.py            # open http://localhost:5000

## Use it
1. An NGO organizer opens **Register your NGO** (creates the NGO + organizer account).
2. Organizer creates events, posts needs (Food/Grocery, Funds, Medical assistance), shows the event QR.
3. Volunteers register, join NGOs, sign up for events, scan the QR on the event day.

## QR check-in from phones
Phones must reach your computer. Run on the same Wi-Fi and set the address the QR should contain:
    set BASE_URL=http://192.168.1.20:5000        (Windows)
    export BASE_URL=http://192.168.1.20:5000     (Mac/Linux)
For a public demo, deploy the app (e.g. PythonAnywhere/Render) and set BASE_URL to its https address.

## Optional email notifications
Set SMTP_HOST, SMTP_PORT (587), SMTP_USER, SMTP_PASS, MAIL_FROM. Without them the button explains that email is not configured.

## Files
app.py (all routes + schema) · templates/ · static/style.css
