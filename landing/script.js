const APK_URL = "https://github.com/toscanasystems/lumina-security/releases/latest/download/lumina.apk";

document.querySelectorAll("[data-apk]").forEach((node) => {
  node.href = APK_URL;
});

function openTarget() {
  const target = location.hash ? document.getElementById(location.hash.slice(1)) : null;
  if (target && target.tagName === "DETAILS") {
    target.open = true;
  }
}

window.addEventListener("hashchange", openTarget);
openTarget();
