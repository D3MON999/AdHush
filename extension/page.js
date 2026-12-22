// Tells background.js that a page opened, so it can hide the elements the user blocked there.
chrome.runtime.sendMessage({ type: 'page' }).catch(() => {});
