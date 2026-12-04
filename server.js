const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const path = require("path");

const app = express();

app.set("trust proxy", 1);

const usePostgres = !!process.env.DATABASE_URL;
let query;
let pool = null;

if (usePostgres) {
    const { Pool } = require("pg");
    const url = process.env.DATABASE_URL;

    pool = new Pool({
        connectionString: url,
        ssl: /render\.com/.test(url) ? { rejectUnauthorized: false } : false
    });

    query = async function (sql, params) {
        let n = 0;
        const result = await pool.query(sql.replace(/\?/g, function () {
            n++;
            return "$" + n;
        }), params || []);
        return result.rows;
    };
} else {
    const Database = require("better-sqlite3");
    const sqlite = new Database("database.db");

    query = async function (sql, params) {
        const stmt = sqlite.prepare(sql);
        if (stmt.reader) return stmt.all(...(params || []));
        stmt.run(...(params || []));
        return [];
    };
}

async function setupDatabase() {
    if (usePostgres) {
        await query(
            "CREATE TABLE IF NOT EXISTS users (" +
            "id SERIAL PRIMARY KEY, " +
            "username TEXT NOT NULL, " +
            "password TEXT NOT NULL, " +
            "wrong_tries INTEGER DEFAULT 0, " +
            "locked_until BIGINT DEFAULT 0, " +
            "created_at BIGINT DEFAULT 0, " +
            "last_login BIGINT DEFAULT 0)"
        );
        await query("CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower " +
                    "ON users (LOWER(username))");
        await query(
            "CREATE TABLE IF NOT EXISTS audit_log (" +
            "id SERIAL PRIMARY KEY, " +
            "username TEXT, " +
            "event TEXT NOT NULL, " +
            "detail TEXT, " +
            "ip TEXT, " +
            "created_at BIGINT NOT NULL)"
        );
    } else {
        await query(
            "CREATE TABLE IF NOT EXISTS users (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
            "username TEXT UNIQUE NOT NULL COLLATE NOCASE, " +
            "password TEXT NOT NULL, " +
            "wrong_tries INTEGER DEFAULT 0, " +
            "locked_until INTEGER DEFAULT 0, " +
            "created_at INTEGER DEFAULT 0, " +
            "last_login INTEGER DEFAULT 0)"
        );
        await query(
            "CREATE TABLE IF NOT EXISTS audit_log (" +
            "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
            "username TEXT, " +
            "event TEXT NOT NULL, " +
            "detail TEXT, " +
            "ip TEXT, " +
            "created_at INTEGER NOT NULL)"
        );
        for (const column of ["created_at", "last_login"]) {
            try {
                await query("ALTER TABLE users ADD COLUMN " + column +
                            " INTEGER DEFAULT 0");
            } catch (error) {}
        }
    }
}

app.use(express.urlencoded({ extended: false }));
app.use(express.static("public"));

const sessionOptions = {
    secret: process.env.SESSION_SECRET || "change-this-to-any-long-random-text",
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: 24 * 60 * 60 * 1000
    }
};

if (usePostgres) {
    const PgStore = require("connect-pg-simple")(session);
    sessionOptions.store = new PgStore({
        pool: pool,
        createTableIfMissing: true
    });
}

app.use(session(sessionOptions));

async function audit(req, username, event, detail) {
    try {
        await query(
            "INSERT INTO audit_log (username, event, detail, ip, created_at) " +
            "VALUES (?, ?, ?, ?, ?)",
            [username || "", event, detail || "", req.ip || "", Date.now()]);
    } catch (error) {
        console.error("Audit log failed:", error);
    }
}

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

app.post("/login", async function (req, res) {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";

    if (username === "" || password === "") {
        return goBack(res, "/", "Please fill in all fields.", "error",
                      { username: username });
    }

    const guess = guesses.get(req.ip) || { count: 0, until: 0 };

    if (guess.until > Date.now()) {
        await audit(req, username, "LOGIN_BLOCKED", "Too many attempts from this IP");
        return blockGuessing(res, username, guess.until);
    }

    const rows = await query(
        "SELECT * FROM users WHERE LOWER(username) = LOWER(?)", [username]);
    const user = rows[0];

    if (user && Number(user.locked_until) > Date.now()) {
        await audit(req, user.username, "LOGIN_BLOCKED", "Account is locked");
        return goBack(res, "/", "Account locked.", "error",
                      { username: username, until: Number(user.locked_until) });
    }

    if (user && bcrypt.compareSync(password, user.password)) {
        await query(
            "UPDATE users SET wrong_tries = 0, locked_until = 0, last_login = ? " +
            "WHERE id = ?", [Date.now(), user.id]);

        req.session.username = user.username;
        await audit(req, user.username, "LOGIN_SUCCESS", "");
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
            await audit(req, username, "LOGIN_BLOCKED", "Too many attempts from this IP");
            return blockGuessing(res, username, guess.until);
        }
    }

    await audit(req, username, "LOGIN_FAILED",
                user ? "Wrong password" : "Unknown username");

    let message = "Invalid username or password.";
    const extra = { username: username };

    if (user) {
        const tries = user.wrong_tries + 1;

        if (tries >= MAX_TRIES) {
            extra.until = Date.now() + LOCK_SECONDS * 1000;
            await query("UPDATE users SET wrong_tries = 0, locked_until = ? WHERE id = ?",
                        [extra.until, user.id]);
            message = "Account locked.";
            await audit(req, user.username, "ACCOUNT_LOCKED",
                        "Too many wrong passwords");
        } else {
            await query("UPDATE users SET wrong_tries = ? WHERE id = ?",
                        [tries, user.id]);

            const left = MAX_TRIES - tries;
            message += " " + left + (left === 1 ? " attempt" : " attempts") + " left.";
        }
    }

    goBack(res, "/", message, "error", extra);
});

app.get("/signup", function (req, res) {
    sendPage(res, "signup.html");
});

app.post("/signup", async function (req, res) {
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
    } else if ((await query("SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
                            [username])).length > 0) {
        message = "Username is already taken.";
    } else {
        const hashed = bcrypt.hashSync(password, 10);
        await query(
            "INSERT INTO users (username, password, created_at) VALUES (?, ?, ?)",
            [username, hashed, Date.now()]);
        await audit(req, username, "SIGNUP", "New account created");
        message = "Account created successfully.";
        type = "success";
    }

    goBack(res, "/signup", message, type);
});

app.get("/welcome", requireLogin, function (req, res) {
    res.set("Cache-Control", "no-store");
    sendPage(res, "logout.html");
});

    app.get("/api/me", requireLogin, function (req, res) {
        res.set("Cache-Control", "no-store");
        res.json({ me: req.session.username });
    });

    const rows = await query(
        "SELECT id, username, created_at, last_login FROM users ORDER BY id");

    res.json({
        me: req.session.username,
        users: rows.map(function (row) {
            return {
                id: row.id,
                username: row.username,
                createdAt: Number(row.created_at),
                lastLogin: Number(row.last_login)
            };
        })
    });
});

app.get("/api/audit", requireLogin, async function (req, res) {
    res.set("Cache-Control", "no-store");

    const rows = await query(
        "SELECT id, username, event, detail, ip, created_at FROM audit_log " +
        "ORDER BY id DESC LIMIT 50");

    res.json(rows.map(function (row) {
        return {
            id: row.id,
            username: row.username,
            event: row.event,
            detail: row.detail,
            ip: row.ip,
            createdAt: Number(row.created_at)
        };
    }));
});

app.post("/logout", async function (req, res) {
    await audit(req, req.session.username, "LOGOUT", "");
    req.session.destroy(function () {
        res.redirect("/");
    });
});

app.use(function (error, req, res, next) {
    console.error(error);
    res.status(500).send("Something went wrong. Please try again.");
});

const PORT = process.env.PORT || 3000;

setupDatabase().then(function () {
    app.listen(PORT, "0.0.0.0", function () {
        console.log("Server running on port " + PORT +
                    (usePostgres ? " (PostgreSQL)" : " (SQLite)"));
    });
}).catch(function (error) {
    console.error("Database setup failed:", error);
    process.exit(1);
});