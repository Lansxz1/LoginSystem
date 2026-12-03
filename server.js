const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");

const MAX_TRIES = 5;
const LOCK_SECONDS = 30;
const attempts = {};
const app = express();
const db = new Database("database.db");

db.exec(
    "CREATE TABLE IF NOT EXISTS users (" +
    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
    "username TEXT UNIQUE NOT NULL COLLATE NOCASE, " +
    "password TEXT NOT NULL, " +
    "wrong_tries INTEGER DEFAULT 0, " +
    "locked_until INTEGER DEFAULT 0)"
);

app.use(express.json());
app.use(express.static("public"));
app.use(session({
    secret: "change-this-to-any-long-random-text",
    resave: false,
    saveUninitialized: false
}));

function checkPassword(password, username) {
    if (/\s/.test(password)) return "Password cannot have spaces.";
    if (password.length < 8) return "Password must be at least 8 characters.";
    if (!/[A-Z]/.test(password)) return "Password needs an uppercase letter.";
    if (!/[a-z]/.test(password)) return "Password needs a lowercase letter.";
    if (!/[0-9]/.test(password)) return "Password needs a number.";
    if (!/[^A-Za-z0-9]/.test(password)) return "Password needs a special character.";
    if (password.toLowerCase().includes(username.toLowerCase())) {
        return "Password cannot contain your username.";
    }
    return "";
}

app.get("/", function (req, res) {
    if (req.session.username) {
        res.redirect("/logout");
        return;
    }
    res.set("Cache-Control", "no-store");
    res.sendFile("pages/login.html", { root: __dirname });
});

app.get("/signup", function (req, res) {
    res.sendFile("pages/signup.html", { root: __dirname });
});

app.get("/logout", function (req, res) {
    if (!req.session.username) {
        res.redirect("/");
        return;
    }
    res.set("Cache-Control", "no-store");
    res.sendFile("pages/logout.html", { root: __dirname });
});


app.post("/login", function (req, res) {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";

    const key = username.toLowerCase();

    if (!attempts[key]) {
        attempts[key] = { tries: 0, lockedUntil: 0 };
    }

    const record = attempts[key];

    if (record.lockedUntil > Date.now()) {
        const secondsLeft = Math.ceil((record.lockedUntil - Date.now()) / 1000);
        res.json({ success: false, secondsLeft: secondsLeft });
        return;
    }

    const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);

    if (user && bcrypt.compareSync(password, user.password)) {
        record.tries = 0;
        req.session.username = user.username;
        res.json({ success: true });
        return;
    }

    record.tries++;

    if (record.tries >= MAX_TRIES) {
        record.tries = 0;
        record.lockedUntil = Date.now() + LOCK_SECONDS * 1000;
        res.json({ success: false, secondsLeft: LOCK_SECONDS });
        return;
    }

    res.json({ success: false, message: "Invalid username or password." });
});

app.post("/signup", function (req, res) {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";
    const confirmPassword = req.body.confirmPassword || "";
    const terms = req.body.terms;

    const passwordProblem = checkPassword(password, username);
    let message = "";

    if (username === "" || password === "" || confirmPassword === "") {
        message = "Please fill in all fields.";
    } else if (username.length < 4 || username.length > 20) {
        message = "Username must be 4 to 20 characters.";
    } else if (password !== confirmPassword) {
        message = "Passwords do not match.";
    } else if (passwordProblem !== "") {
        message = passwordProblem;
    } else if (!terms) {
        message = "You must agree to the Terms and Conditions.";
    } else if (db.prepare("SELECT id FROM users WHERE username = ?").get(username)) {
        message = "Username is already taken.";
    }

    if (message !== "") {
        res.json({ success: false, message: message });
        return;
    }

    const hashed = bcrypt.hashSync(password, 10);
    db.prepare("INSERT INTO users (username, password) VALUES (?, ?)")
      .run(username, hashed);

    res.json({ success: true, message: "Account created successfully." });
});

// ---------- LOGOUT ----------

app.post("/logout", function (req, res) {
    req.session.destroy(function () {
        res.redirect("/");
    });
});

app.listen(3000, function () {
    console.log("Server running at http://localhost:3000");
});