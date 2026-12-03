function showMessage(text, type) {
    const message = document.getElementById("message");

    if (!message) return;

    message.textContent = text;
    message.className = type || "";
}

const EYE =
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" ' +
    'stroke="currentColor" stroke-width="2" aria-hidden="true">' +
    '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/>' +
    '<circle cx="12" cy="12" r="3"/>';

// Open eye while the password is visible, crossed-out eye while it is hidden.
function setEye(button, visible) {
    button.innerHTML = EYE + (visible ? "" : '<path d="M4 4l16 16"/>') + "</svg>";
    button.setAttribute("aria-label", visible ? "Hide password" : "Show password");
}

function togglePassword(inputId, buttonId) {
    const passwordInput = document.getElementById(inputId);
    const toggleButton = document.getElementById(buttonId);

    if (!passwordInput || !toggleButton) return;

    if (passwordInput.type === "password") {
        passwordInput.type = "text";
        setEye(toggleButton, true);
    } else {
        passwordInput.type = "password";
        setEye(toggleButton, false);
    }
}

function toggleButton() {
    const signupButton = document.getElementById("signupButton");
    const terms = document.getElementById("terms");

    if (!signupButton || !terms) return;

    signupButton.disabled = !terms.checked;
}

document.querySelectorAll(".passwordContainer button").forEach(function (button) {
    setEye(button, false);
});

const params = new URLSearchParams(window.location.search);

if (params.get("message")) {
    showMessage(params.get("message"), params.get("type"));
}

// Login page: keep the username. The password box stays empty.
if (document.getElementById("loginButton") && params.get("username")) {
    document.getElementById("username").value = params.get("username");
    document.getElementById("password").focus();
}

// Show a live countdown while the account is locked.
const lockedUntil = Number(params.get("until"));

if (lockedUntil) {
    const showCountdown = function () {
        const seconds = Math.ceil((lockedUntil - Date.now()) / 1000);

        if (seconds <= 0) {
            clearInterval(timer);
            showMessage("You can try again now.", "success");
            return;
        }

        const word = seconds === 1 ? "second" : "seconds";
        const reason = params.get("reason") === "guess"
            ? "Too many attempts." : "Account locked.";
        showMessage(reason + " You can try again after " +
                    seconds + " " + word + ".", "error");
    };

    const timer = setInterval(showCountdown, 1000);
    showCountdown();
}

// Sign up page: send the form without reloading, so nothing typed is cleared.
const signupForm = document.getElementById("signupForm");

if (signupForm) {
    signupForm.addEventListener("submit", async function (event) {
        event.preventDefault();

        try {
            const response = await fetch("/signup", {
                method: "POST",
                body: new URLSearchParams(new FormData(signupForm))
            });
            const result = new URL(response.url).searchParams;

            showMessage(result.get("message"), result.get("type"));

            if (result.get("type") === "success") {
                signupForm.reset();
                toggleButton();
            }
        } catch (error) {
            showMessage("Could not reach the server.", "error");
        }
    });
}

if (document.getElementById("signupButton")) {
    toggleButton();
}