/** The value that the server put on the page's own script. The attribute reads as empty, so this takes the property. */
export const nonce = () => document.querySelector<HTMLScriptElement>("script[nonce]")?.nonce ?? "";
