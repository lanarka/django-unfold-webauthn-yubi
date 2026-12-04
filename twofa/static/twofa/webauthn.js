
// Minimal dependency-free WebAuthn client used by the login and key pages.
const WA = (() => {
  const b64uToBuf = (s) => {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    s += "=".repeat((4 - (s.length % 4)) % 4);
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer;
  };
  const bufToB64u = (b) =>
    btoa(String.fromCharCode(...new Uint8Array(b)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const csrfToken = () =>
    document.querySelector("[name=csrfmiddlewaretoken]").value;

  async function post(url, body) {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRFToken": csrfToken(), "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
    return data;
  }

  function checkSupport() {
    if (!window.PublicKeyCredential) {
      throw new Error(
        "This browser does not support WebAuthn, or the page is not served from localhost/HTTPS."
      );
    }
  }


  // Register a new security key for the signed-in user.
  async function registerKey(urls, name) {
    checkSupport();
    const options = await post(urls.options);
    options.challenge = b64uToBuf(options.challenge);
    options.user.id = b64uToBuf(options.user.id);
    (options.excludeCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id)));

    const cred = await navigator.credentials.create({ publicKey: options });
    return post(urls.verify, {
      name,
      credential: {
        id: cred.id,
        rawId: bufToB64u(cred.rawId),
        type: cred.type,
        response: {
          attestationObject: bufToB64u(cred.response.attestationObject),
          clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        },
        clientExtensionResults: cred.getClientExtensionResults(),
      },
    });
  }


  // Prove possession of a registered key (second step of the login).
  async function authenticate(urls) {
    checkSupport();
    const options = await post(urls.options);
    options.challenge = b64uToBuf(options.challenge);
    (options.allowCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id)));

    const cred = await navigator.credentials.get({ publicKey: options });
    return post(urls.verify, {
      id: cred.id,
      rawId: bufToB64u(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: bufToB64u(cred.response.authenticatorData),
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        signature: bufToB64u(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
      },
      clientExtensionResults: cred.getClientExtensionResults(),
    });
  }

  return { registerKey, authenticate };
})();
