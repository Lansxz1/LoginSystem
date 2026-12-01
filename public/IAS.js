function showMessage(text, type) {
    const message = document.getElementById("message");

    if (!message) return;

    message.textContent = text;
    message.className = type || "";
}

function togglePassword(inputId, buttonId) {
    const passwordInput = document.getElementById(inputId);
    const toggleButton = document.getElementById(buttonId);

    if (!passwordInput || !toggleButton) return;

    if (passwordInput.type === "password") {
        passwordInput.type = "text";
        toggleButton.textContent = "Hide";
    } else {
        passwordInput.type = "password";
        toggleButton.textContent = "Show";
    }
}

function toggleButton() {
    const signupButton = document.getElementById("signupButton");
    const terms = document.getElementById("terms");

    if (!signupButton || !terms) return;

    signupButton.disabled = !terms.checked;
}

const params = new URLSearchParams(window.location.search);

if (params.get("message")) {
    showMessage(params.get("message"), params.get("type"));
}

if (document.getElementById("signupButton")) {
    toggleButton();
}