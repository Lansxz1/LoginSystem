
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");

const app = express();

app.set("trust proxy", 1);

const db = new Database("database.db");

db.exec(
    "CREATE TABLE IF NOT EXISTS users (" +
    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
    "username TEXT UNIQUE NOT NULL COLLATE NOCASE, " +
    "password TEXT NOT NULL, " +
    "wrong_tries INTEGER DEFAULT 0, " +
    "locked_until INTEGER DEFAULT 0)"
);

app.use(express.urlencoded({ extended: false }));
app.use(express.static("public"));

app.use(session({
    secret: process.env.SESSION_SECRET || "change-this-to-any-long-random-text",
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: 24 * 60 * 60 * 1000
    }
}));

function sendPage(res, fileName) {
    res.sendFile(path.join(__dirname, "pages", fileName));
}

const MAX_TRIES = 5;
const LOCK_SECONDS = 30;
const MAX_GUESSES = 10;

const guesses = new Map();

function blockGuessing(res, username, until) {
    goBack(res, "/", "Too many attempts.", "error",
           { username: username, until: until, reason: "guess" });
}

function goBack(res, page, message, type, extra) {
    const params = new URLSearchParams({ message: message, type: type, ...extra });
    res.redirect(page + "?" + params.toString());
}

function checkPassword(password, username) {
    let hasUpper = false;
    let hasLower = false;
    let hasNumber = false;
    let hasSpecial = false;

    for (let i = 0; i < password.length; i++) {
        const character = password.charAt(i);

        if (/\s/.test(character)) {
            return "Password cannot have spaces.";
        } else if (character >= "A" && character <= "Z") {
            hasUpper = true;
        } else if (character >= "a" && character <= "z") {
            hasLower = true;
        } else if (character >= "0" && character <= "9") {
            hasNumber = true;
        } else {
            hasSpecial = true;
        }
    }

    if (password.length < 8) return "Password must be at least 8 characters.";
    if (!hasUpper) return "Password needs an uppercase letter.";
    if (!hasLower) return "Password needs a lowercase letter.";
    if (!hasNumber) return "Password needs a number.";
    if (!hasSpecial) return "Password needs a special character.";
    if (password.toLowerCase().includes(username.toLowerCase())) {
        return "Password cannot contain your username.";
    }

    return "";
}

function requireLogin(req, res, next) {
    if (!req.session.username) {
        return res.redirect("/");
    }
    next();
}

app.get("/", function (req, res) {
    if (req.session.username) {
        return res.redirect("/welcome");
    }
    sendPage(res, "login.html");
});

app.post("/login", function (req, res) {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";

    if (username === "" || password === "") {
        return goBack(res, "/", "Please fill in all fields.", "error",
                      { username: username });
    }

    const guess = guesses.get(req.ip) || { count: 0, until: 0 };

    if (guess.until > Date.now()) {
        return blockGuessing(res, username, guess.until);
    }

    const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);

    if (user && user.locked_until > Date.now()) {
        return goBack(res, "/", "Account locked.", "error",
                      { username: username, until: user.locked_until });
    }

    if (user && bcrypt.compareSync(password, user.password)) {
        db.prepare("UPDATE users SET wrong_tries = 0, locked_until = 0 WHERE id = ?")
          .run(user.id);

        req.session.username = user.username;
        return res.redirect("/welcome");
    }

    if (!user) {
        guess.count++;

        if (guess.count >= MAX_GUESSES) {
            guess.count = 0;
            guess.until = Date.now() + LOCK_SECONDS * 1000;
        }

        guesses.set(req.ip, guess);

        if (guess.until > Date.now()) {
            return blockGuessing(res, username, guess.until);
        }
    }

    let message = "Invalid username or password.";
    const extra = { username: username };

    if (user) {
        const tries = user.wrong_tries + 1;

        if (tries >= MAX_TRIES) {
            extra.until = Date.now() + LOCK_SECONDS * 1000;
            db.prepare("UPDATE users SET wrong_tries = 0, locked_until = ? WHERE id = ?")
              .run(extra.until, user.id);
            message = "Account locked.";
        } else {
            db.prepare("UPDATE users SET wrong_tries = ? WHERE id = ?")
              .run(tries, user.id);

            const left = MAX_TRIES - tries;
            message += " " + left + (left === 1 ? " attempt" : " attempts") + " left.";
        }
    }

    goBack(res, "/", message, "error", extra);
});

app.get("/signup", function (req, res) {
    sendPage(res, "signup.html");
});

app.post("/signup", function (req, res) {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";
    const confirmPassword = req.body.confirmPassword || "";
    const terms = req.body.terms;

    let message = "";
    let type = "error";

    if (username === "" || password === "" || confirmPassword === "") {
        message = "Please fill in all fields.";
    } else if (username.length < 4 || username.length > 20) {
        message = "Username must be 4 to 20 characters.";
    } else if (checkPassword(password, username) !== "") {
        message = checkPassword(password, username);
    } else if (password !== confirmPassword) {
        message = "Passwords do not match.";
    } else if (!terms) {
        message = "You must agree to the Terms and Conditions.";
    } else if (db.prepare("SELECT id FROM users WHERE username = ?").get(username)) {
        message = "Username is already taken.";
    } else {
        const hashed = bcrypt.hashSync(password, 10);
        db.prepare("INSERT INTO users (username, password) VALUES (?, ?)")
          .run(username, hashed);
        message = "Account created successfully.";
        type = "success";
    }

    goBack(res, "/signup", message, type);
});

app.get("/welcome", requireLogin, function (req, res) {
    res.set("Cache-Control", "no-store");
    sendPage(res, "logout.html");
});

app.post("/logout", function (req, res) {
    req.session.destroy(function () {
        res.redirect("/");
    });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", function () {
    console.log("Server running on port " + PORT);
});
