const APK_URL = "https://github.com/toscanasystems/lumina-security/releases/latest/download/lumina.apk";

document.querySelectorAll("[data-apk]").forEach((node) => {
  node.href = APK_URL;
});
