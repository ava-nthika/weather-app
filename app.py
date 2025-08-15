import os
import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash
import requests

# -----------------------------
# App Setup
# -----------------------------
app = Flask(__name__, template_folder="templates")
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "super-secret-change-me")
app.config["DATABASE"] = os.path.join(os.path.dirname(__file__), "weather.db")


# -----------------------------
# Database Helpers
# -----------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    """)
    db.commit()

# ✅ Flask 3-safe: initialize the DB once using an app context
with app.app_context():
    init_db()


# -----------------------------
# Auth Utilities
# -----------------------------
def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    user = db.execute("SELECT id, username, created_at FROM users WHERE id = ?", (uid,)).fetchone()
    return user

def login_required(view_func):
    from functools import wraps
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped


# -----------------------------
# Open-Meteo API Helpers
# -----------------------------
GEOCODE_URL = "https://geocoding-api.open-meteo.com/v1/search"
WEATHER_URL = "https://api.open-meteo.com/v1/forecast"

def geocode_city(city):
    """
    Returns dict: {name, country, latitude, longitude} or None if not found.
    """
    try:
        r = requests.get(GEOCODE_URL, params={"name": city, "count": 1}, timeout=10)
        r.raise_for_status()
        data = r.json()
        results = data.get("results", [])
        if not results:
            return None
        top = results[0]
        return {
            "name": top.get("name"),
            "country": top.get("country"),
            "latitude": top.get("latitude"),
            "longitude": top.get("longitude"),
        }
    except Exception:
        return None

def fetch_weather(lat, lon):
    """
    Returns a dict with current conditions + 5-day forecast using Open-Meteo.
    """
    try:
        params = {
            "latitude": lat,
            "longitude": lon,
            "current_weather": True,
            "hourly": "temperature_2m,relative_humidity_2m,apparent_temperature,wind_speed_10m",
            "daily": "weathercode,temperature_2m_max,temperature_2m_min,precipitation_probability_max",
            "timezone": "auto",
        }
        r = requests.get(WEATHER_URL, params=params, timeout=10)
        r.raise_for_status()
        data = r.json()

        current = data.get("current_weather", {})
        daily = data.get("daily", {})
        forecast = []
        # Safeguard against missing arrays
        times = daily.get("time", [])[:5]
        wcodes = daily.get("weathercode", [])[:5]
        tmaxs = daily.get("temperature_2m_max", [])[:5]
        tmins = daily.get("temperature_2m_min", [])[:5]
        prcps = daily.get("precipitation_probability_max", [])[:5]

        for i, day in enumerate(times):
            forecast.append({
                "date": day,
                "wcode": (wcodes[i] if i < len(wcodes) else None),
                "tmax": (tmaxs[i] if i < len(tmaxs) else None),
                "tmin": (tmins[i] if i < len(tmins) else None),
                "prcp": (prcps[i] if i < len(prcps) else None),
            })
        return {"current": current, "forecast": forecast}
    except Exception:
        return None

# Cute icon mapping for Open-Meteo weather codes
WMO_ICONS = {
    0: "☀️ Clear sky",
    1: "🌤️ Mostly clear",
    2: "⛅ Partly cloudy",
    3: "☁️ Overcast",
    45: "🌫️ Fog",
    48: "🌫️ Depositing rime fog",
    51: "🌦️ Light drizzle",
    53: "🌦️ Drizzle",
    55: "🌧️ Heavy drizzle",
    56: "🌧️ Freezing drizzle",
    57: "🌧️ Freezing drizzle (dense)",
    61: "🌦️ Light rain",
    63: "🌧️ Rain",
    65: "🌧️ Heavy rain",
    66: "🌨️ Freezing rain",
    67: "🌨️ Freezing rain (heavy)",
    71: "🌨️ Light snow",
    73: "🌨️ Snow",
    75: "❄️ Heavy snow",
    77: "🌨️ Snow grains",
    80: "🌧️ Rain showers",
    81: "🌧️ Showers",
    82: "⛈️ Violent showers",
    85: "🌨️ Snow showers",
    86: "❄️ Snow showers (heavy)",
    95: "⛈️ Thunderstorm",
    96: "⛈️ Thunderstorm w/ hail",
    99: "⛈️ Thunderstorm w/ heavy hail",
}

def describe_code(code):
    if code is None:
        return "—"
    try:
        return WMO_ICONS.get(int(code), "🌤️ Weather")
    except Exception:
        return "🌤️ Weather"


# -----------------------------
# Routes: Auth
# -----------------------------
@app.route("/")
def home():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            flash("Please fill all fields.", "danger")
            return render_template("signup.html")
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), datetime.utcnow().isoformat()),
            )
            db.commit()
            flash("Account created! Please log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already taken. Try another one.", "danger")
    return render_template("signup.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Welcome back! ✨", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid username or password.", "danger")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out. See you soon! 💖", "info")
    return redirect(url_for("login"))


# -----------------------------
# Routes: App
# -----------------------------
@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    weather = None
    place = None
    if request.method == "POST":
        city = request.form.get("city", "").strip()
        if not city:
            flash("Please type a city name.", "warning")
            return render_template("dashboard.html", user=current_user(), weather=None, place=None, describe_code=describe_code)

        geo = geocode_city(city)
        if not geo:
            flash("City not found. Try a different name.", "danger")
            return render_template("dashboard.html", user=current_user(), weather=None, place=None, describe_code=describe_code)

        w = fetch_weather(geo["latitude"], geo["longitude"])
        if not w:
            flash("Could not fetch weather. Please try again.", "danger")
            return render_template("dashboard.html", user=current_user(), weather=None, place=None, describe_code=describe_code)

        place = geo
        weather = w

    return render_template("dashboard.html", user=current_user(), weather=weather, place=place, describe_code=describe_code)


# -----------------------------
# Run
# -----------------------------
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=True, host="127.0.0.1", port=port)
