(() => {
  "use strict";

  const status = document.getElementById("status");
  const logoutButton = document.getElementById("logout");
  let bootstrapToken = window.location.hash.slice(1);
  let csrfToken = "";

  window.history.replaceState(null, "", "/");

  const showFailure = (message) => {
    csrfToken = "";
    logoutButton.hidden = true;
    status.textContent = message;
  };

  const readSession = async () => {
    const response = await fetch("/api/v1/session/csrf", {
      credentials: "same-origin",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
    if (!response.ok) {
      throw new Error("Session unavailable");
    }
    const payload = await response.json();
    if (typeof payload.csrfToken !== "string") {
      throw new Error("Session response invalid");
    }
    csrfToken = payload.csrfToken;
    status.textContent = "Secure local session active.";
    logoutButton.hidden = false;
  };

  const start = async () => {
    if (bootstrapToken) {
      const body = JSON.stringify({ bootstrapToken });
      try {
        const response = await fetch("/api/v1/session/bootstrap", {
          method: "POST",
          credentials: "same-origin",
          redirect: "error",
          referrerPolicy: "no-referrer",
          headers: { "Content-Type": "application/json" },
          body,
        });
        if (!response.ok) {
          throw new Error("Bootstrap rejected");
        }
        await readSession();
      } catch {
        showFailure("The session link could not be used. Ask the local launcher for a new link.");
      } finally {
        bootstrapToken = "";
      }
      return;
    }

    try {
      await readSession();
    } catch {
      showFailure("Open a new session link from the local launcher.");
    }
  };

  logoutButton.addEventListener("click", async () => {
    if (!csrfToken) {
      return;
    }
    try {
      const response = await fetch("/api/v1/session/logout", {
        method: "POST",
        credentials: "same-origin",
        redirect: "error",
        referrerPolicy: "no-referrer",
        headers: {
          "Content-Type": "application/json",
          "X-Collatral-CSRF": csrfToken,
        },
        body: "{}",
      });
      if (!response.ok) {
        throw new Error("Logout rejected");
      }
      showFailure("Local session ended. Ask the local launcher for a new link.");
    } catch {
      showFailure("Logout failed. Close this tab and use the local launcher.");
    }
  });

  window.addEventListener("hashchange", () => {
    bootstrapToken = window.location.hash.slice(1);
    window.history.replaceState(null, "", "/");
    void start();
  });

  void start();
})();
