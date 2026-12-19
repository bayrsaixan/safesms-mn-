(function () {
  "use strict";
  try {
    var t = localStorage.getItem("safesms_theme");
    if (t === "dark" || t === "light") {
      document.documentElement.setAttribute("data-theme", t);
    } else {
      document.documentElement.setAttribute("data-theme", "dark");
    }
  } catch (_) {
    document.documentElement.setAttribute("data-theme", "dark");
  }
})();
