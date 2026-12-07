const signupForm = document.getElementById("signup");
const verifyForm = document.getElementById("verify");
const loginForm = document.getElementById("login");
const socialEmailForm = document.getElementById("social-email");
const socialConfirmForm = document.getElementById("social-confirm");
const socialLoginForm = document.getElementById("social-login");
const resendButton = document.getElementById("resend");
const profileButton = document.getElementById("profile");
const usersButton = document.getElementById("users");
const accountResponse = document.getElementById("account-response");
const statusMessage = document.getElementById("status");
const buttons = document.querySelectorAll("main button");

let requestInProgress = false;

signupForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    runAction(async () => {
        const email = signupForm.elements.email.value;
        await postForm(signupForm);
        verifyForm.elements.email.value = email;
        signupForm.reset();
        showMessage("Account created. Check your email for the verification code.");
    });
});

verifyForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    runAction(async () => {
        const email = verifyForm.elements.email.value;
        await postForm(verifyForm);
        loginForm.elements.email.value = email;
        verifyForm.elements.verificationCode.value = "";
        showMessage("Email verified. You can now log in.");
    });
});

resendButton?.addEventListener("click", () => {
    const email = verifyForm.elements.email;
    if (!email.reportValidity()) {
        return;
    }

    runAction(async () => {
        // The resend endpoint expects email in the URL, not in a JSON body.
        const url = new URL(resendButton.dataset.url, window.location.origin);
        url.searchParams.set("email", email.value);
        await sendRequest(url, { method: "POST" });
        verifyForm.elements.verificationCode.value = "";
        showMessage("A new verification code was sent.");
    });
});

socialEmailForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    runAction(async () => {
        await postSocialForm(socialEmailForm);
        window.location.reload();
    });
});

socialConfirmForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    submitSocialLogin(socialConfirmForm);
});

if (socialLoginForm) {
    submitSocialLogin(socialLoginForm);
}

profileButton?.addEventListener("click", () => showAccountData(profileButton.dataset.url));
usersButton?.addEventListener("click", () => showAccountData(usersButton.dataset.url));

function postForm(form) {
    // The input names match the fields the API expects in JSON.
    const data = Object.fromEntries(new FormData(form));
    delete data._csrf;
    return sendRequest(form.action, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data)
    });
}

function postSocialForm(form) {
    return sendRequest(form.action, {
        method: "POST",
        body: new URLSearchParams(new FormData(form))
    });
}

function submitSocialLogin(form) {
    runAction(async () => {
        await postSocialForm(form);
        window.location.reload();
    });
}

async function sendRequest(url, options) {
    const response = await fetch(url, options);
    if (response.ok) {
        return response;
    }

    const responseType = response.headers.get("Content-Type") || "";
    if (responseType.startsWith("text/plain")) {
        throw new Error(await response.text());
    }
    throw new Error(`Request failed (HTTP ${response.status}).`);
}

function showAccountData(url) {
    runAction(async () => {
        const response = await fetch(url);
        if (response.status === 401) {
            window.location.reload();
            return;
        }
        if (!response.ok) {
            throw new Error(`Request failed (HTTP ${response.status}).`);
        }
        const data = await response.json();
        accountResponse.textContent = JSON.stringify(data, null, 2);
        accountResponse.hidden = false;
        showMessage("Account data loaded.");
    });
}

async function runAction(action) {
    if (requestInProgress) {
        return;
    }

    requestInProgress = true;
    buttons.forEach((button) => { button.disabled = true; });
    showMessage("Sending request…");
    try {
        await action();
    } catch (error) {
        showMessage(error.message, true);
    } finally {
        buttons.forEach((button) => { button.disabled = false; });
        requestInProgress = false;
    }
}

function showMessage(message, isError = false) {
    statusMessage.textContent = message;
    statusMessage.dataset.error = isError;
}
