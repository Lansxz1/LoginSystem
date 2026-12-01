const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");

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

app.use(express.urlencoded({ extended: false }));
app.use(express.static("public"));
app.use(session({
    secret: "change-this-to-any-long-random-text",
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true }
}));

function sendPage(res, fileName) {
    res.sendFile(path.join(__dirname, "pages", fileName));
}

function goBack(res, page, message, type) {
    res.redirect(page + "?message=" + encodeURIComponent(message) +
                 "&type=" + type);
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
        return goBack(res, "/", "Please fill in all fields.", "error");
    }

    const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);

    if (user && user.locked_until > Date.now()) {
        const secondsLeft = Math.ceil((user.locked_until - Date.now()) / 1000);
        const word = secondsLeft === 1 ? "second" : "seconds";

        return goBack(res, "/",
            "Account locked. Please try again after " +
            secondsLeft + " " + word + ".", "error");
    }

    if (user && bcrypt.compareSync(password, user.password)) {
        db.prepare("UPDATE users SET wrong_tries = 0, locked_until = 0 WHERE id = ?")
          .run(user.id);

        req.session.username = user.username;
        return res.redirect("/welcome");
    }

    let message = "Invalid username or password.";

    if (user) {
        const tries = user.wrong_tries + 1;

        if (tries >= 3) {
            db.prepare("UPDATE users SET wrong_tries = 0, locked_until = ? WHERE id = ?")
              .run(Date.now() + 30000, user.id);
            message = "Account locked. Please try again after 30 seconds.";
        } else {
            db.prepare("UPDATE users SET wrong_tries = ? WHERE id = ?")
              .run(tries, user.id);
        }
    }

    goBack(res, "/", message, "error");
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
    } else if (/\s/.test(username)) {
        message = "Username cannot have spaces.";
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
    sendPage(res, "welcome.html");
});

app.post("/logout", function (req, res) {
    req.session.destroy(function () {
        res.redirect("/");
    });
});

app.listen(3000, function () {
    console.log("Server running at http://localhost:3000");
});