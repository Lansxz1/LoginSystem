let timer = null;

const eyeOpen =
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>' +
    '<circle cx="12" cy="12" r="3"/></svg>';

const eyeClosed =
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/>' +
    '<line x1="1" y1="1" x2="23" y2="23"/></svg>';

function showMessage(text, type) {
    const message = document.getElementById("message");
    message.textContent = text;
    message.className = type;
}

function togglePassword(inputId, buttonId) {
    const input = document.getElementById(inputId);
    const button = document.getElementById(buttonId);

    if (input.type === "password") {
        input.type = "text";
        button.innerHTML = eyeClosed;
    } else {
        input.type = "password";
        button.innerHTML = eyeOpen;
    }
}

function hidePasswords() {
    const inputs = document.querySelectorAll(".passwordContainer input");
    const buttons = document.querySelectorAll(".passwordContainer button");

    for (let i = 0; i < inputs.length; i++) {
        inputs[i].type = "password";
        buttons[i].innerHTML = eyeOpen;
    }
}

function toggleButton() {
    const signupButton = document.getElementById("signupButton");
    const terms = document.getElementById("terms");
    signupButton.disabled = !terms.checked;
}

function sendToServer(url, data, whenDone) {
    fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data)
    })
        .then(function (response) {
            return response.json();
        })
        .then(whenDone)
        .catch(function () {
            showMessage("Cannot reach the server.", "error");
        });
}

function startCountdown(seconds) {
    const loginButton = document.getElementById("loginButton");
    let secondsLeft = seconds;

    if (timer !== null) {
        clearInterval(timer);
    }

    loginButton.disabled = true;

    function tick() {
        if (secondsLeft <= 0) {
            clearInterval(timer);
            timer = null;
            loginButton.disabled = false;
            showMessage("You can try again now.", "success");
            return;
        }

        const word = secondsLeft === 1 ? "second" : "seconds";
        showMessage("Account locked. Please try again after " + secondsLeft + " " + word + ".", "error");
        secondsLeft--;
    }

    tick();
    timer = setInterval(tick, 1000);
}

function login(event) {
    event.preventDefault();

    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;

    if (username === "" || password === "") {
        showMessage("Please fill in all fields.", "error");
        return;
    }

    sendToServer("/login", { username: username, password: password }, function (result) {
        if (result.success) {
            window.location.href = "/logout";
            return;
        }

        document.getElementById("password").value = "";
        hidePasswords();

        if (result.secondsLeft > 0) {
            startCountdown(result.secondsLeft);
        } else {
            showMessage(result.message, "error");
        }
    });
}

function signup(event) {
    event.preventDefault();

    const data = {
        username: document.getElementById("username").value,
        password: document.getElementById("password").value,
        confirmPassword: document.getElementById("confirmPassword").value,
        terms: document.getElementById("terms").checked
    };

    sendToServer("/signup", data, function (result) {
        if (result.success) {
            document.getElementById("signupForm").reset();
            hidePasswords();
            toggleButton();
            showMessage(result.message, "success");
        } else {
            showMessage(result.message, "error");
        }
    });
}

hidePasswords();

if (document.getElementById("signupButton")) {
    toggleButton();
}