// docs.html: the table of contents is open beside the manual, and folds to
// one line above it on a narrow screen.
const toc = document.getElementById("toc") as HTMLDetailsElement | null;
const narrow = matchMedia("(max-width: 860px)");
const fold = () => {
  if (toc) toc.open = !narrow.matches;
};
fold();
narrow.addEventListener("change", fold);
// A link taken on a narrow screen folds the contents again.
toc?.addEventListener("click", (e) => {
  if (narrow.matches && e.target instanceof HTMLAnchorElement) toc.open = false;
});
