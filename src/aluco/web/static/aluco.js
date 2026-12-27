// Eingabetaste auf Knöpfen mit Rückfrage (hx-confirm).
//
// Browser lösen den Knopf schon beim Drücken aus. Wird die Taste gehalten, bestätigen die
// Wiederholungen die Rückfrage, die gerade erst aufgegangen ist. Darum löst die Eingabetaste
// hier erst beim Loslassen aus, wie es die Leertaste ohnehin tut.
(() => {
  "use strict";
  let armed = null;

  const target = (event) =>
    event.key === "Enter" && event.target instanceof Element
      ? event.target.closest("button[hx-confirm]")
      : null;

  document.addEventListener("keydown", (event) => {
    const button = target(event);
    if (!button) return;
    event.preventDefault();
    // Eine Wiederholung zählt nicht: Die Taste wurde dann woanders gedrückt, z. B. im Dialog.
    if (!event.repeat) armed = button;
  }, true);

  document.addEventListener("keyup", (event) => {
    if (event.key !== "Enter") return;
    const button = armed;
    armed = null;
    if (button && button === target(event)) button.click();
  }, true);

  window.addEventListener("blur", () => { armed = null; });
})();
