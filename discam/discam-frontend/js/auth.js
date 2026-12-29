const errorMsg = document.getElementById("error-msg");
const signinForm = document.getElementById("signin-form");
const signupForm = document.getElementById("signup-form");

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function showError(message) {
  errorMsg.textContent = message;
}

function clearError() {
  errorMsg.textContent = "";
}

// Clear error text as soon as the user types again
document.querySelectorAll(".auth-input").forEach((input) => {
  input.addEventListener("input", clearError);
});

// Sign In logic
if (signinForm) {
  signinForm.addEventListener("submit", (e) => {
    e.preventDefault();
    clearError();

    const email = document.getElementById("email").value.trim();
    const password = document.getElementById("password").value;

    if (!emailPattern.test(email)) {
      showError("Please enter a valid email address.");
      return;
    }

    if (password.length === 0) {
      showError("Please enter your password.");
      return;
    }

    sessionStorage.setItem("discam_user_email", email);
    window.location.href = "two-factor.html";
  });
}

// Sign Up logic
if (signupForm) {
  signupForm.addEventListener("submit", (e) => {
    e.preventDefault();
    clearError();

    const username = document.getElementById("username").value.trim();
    const email = document.getElementById("email").value.trim();
    const password = document.getElementById("password").value;
    const confirmPassword = document.getElementById("confirm-password").value;

    if (username.length < 3) {
      showError("Username must be at least 3 characters.");
      return;
    }

    if (!emailPattern.test(email)) {
      showError("Please enter a valid email address.");
      return;
    }

    if (password.length < 8) {
      showError("Password must be at least 8 characters.");
      return;
    }

    if (password !== confirmPassword) {
      showError("Passwords do not match.");
      return;
    }

    sessionStorage.setItem("discam_user_name", username);
    sessionStorage.setItem("discam_user_email", email);
    window.location.href = "two-factor.html";
  });
}