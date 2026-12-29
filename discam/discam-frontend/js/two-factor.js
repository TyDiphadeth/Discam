const DEMO_CODE = "123456";

const form = document.getElementById("two-factor-form");
const inputs = Array.from(document.querySelectorAll(".otp-input"));
const errorMsg = document.getElementById("error-msg");
const resendBtn = document.getElementById("resend-btn");

function setMessage(text, isSuccess = false) {
  errorMsg.textContent = text;
  errorMsg.style.color = isSuccess ? "#23A55A" : "#F23F43";
}

// Focus the first box when the page loads
inputs[0].focus();

inputs.forEach((input, index) => {
  // Only allow numbers and auto-advance to the next box
  input.addEventListener("input", (e) => {
    setMessage("");
    const digit = e.target.value.replace(/\D/g, "").slice(-1);
    e.target.value = digit;

    if (digit && index < inputs.length - 1) {
      inputs[index + 1].focus();
    }
  });

  // Backspace moves to previous box; arrow keys navigate left/right
  input.addEventListener("keydown", (e) => {
    if (e.key === "Backspace" && !input.value && index > 0) {
      inputs[index - 1].value = "";
      inputs[index - 1].focus();
    } else if (e.key === "ArrowLeft" && index > 0) {
      inputs[index - 1].focus();
    } else if (e.key === "ArrowRight" && index < inputs.length - 1) {
      inputs[index + 1].focus();
    }
  });

  // Support pasting a 6-digit code into any box
  input.addEventListener("paste", (e) => {
    e.preventDefault();
    const pasted = (e.clipboardData || window.clipboardData)
      .getData("text")
      .replace(/\D/g, "")
      .slice(0, inputs.length);

    pasted.split("").forEach((char, i) => {
      inputs[i].value = char;
    });

    const nextIndex = Math.min(pasted.length, inputs.length - 1);
    inputs[nextIndex].focus();
  });
});

// Verify code on submit
form.addEventListener("submit", (e) => {
  e.preventDefault();
  const code = inputs.map((input) => input.value).join("");

  if (code.length < inputs.length) {
    setMessage("Please enter all 6 digits.");
    return;
  }

  if (code !== DEMO_CODE) {
    setMessage("Invalid code. Use 123456 to test.");
    inputs.forEach((input) => (input.value = ""));
    inputs[0].focus();
    return;
  }

  setMessage("Verified! You are signed in.", true);

  // Uncomment this line once you create app.html:
  // setTimeout(() => { window.location.href = "app.html"; }, 800);
});

// 30-second Resend cooldown
let cooldown = 0;

resendBtn.addEventListener("click", () => {
  if (cooldown > 0) return;

  setMessage("New code sent (test code: 123456).", true);
  cooldown = 30;
  resendBtn.disabled = true;
  resendBtn.textContent = `Resend (${cooldown}s)`;

  const timer = setInterval(() => {
    cooldown -= 1;
    if (cooldown <= 0) {
      clearInterval(timer);
      resendBtn.disabled = false;
      resendBtn.textContent = "Resend";
    } else {
      resendBtn.textContent = `Resend (${cooldown}s)`;
    }
  }, 1000);
});