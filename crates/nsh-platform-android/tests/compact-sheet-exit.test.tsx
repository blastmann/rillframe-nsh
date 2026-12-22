import { expect, open, test } from "nsh/test";

test("controlled compact sheet stays interactive when its owner vetoes Back", async () => {
  const app = await open("./CompactSheetExit.tsx");
  await app.press("id:show-sheet");
  await app.waitFor("Opens: 1, closes: 0, cancels: 0, requests: 0 (none)");
  await app.back();
  await app.waitFor("Opens: 1, closes: 0, cancels: 1, requests: 1 (cancel)");
  await app.drag("id:sheet-gesture", { x: 0, y: 0 });
  await app.waitFor("Sheet hits: 1");
  await app.wait(300);
  expect(app.texts()).toContain("Opens: 1, closes: 0, cancels: 1, requests: 1 (cancel)");
});

test("compact sheet can reopen via native input after an accepted swipe", async () => {
  const app = await open("./CompactSheetExit.tsx");
  await app.press("id:show-sheet");
  await app.waitFor("Opens: 1, closes: 0, cancels: 0, requests: 0 (none)");
  await app.drag("id:sheet-gesture", { x: 0, y: 68 });
  // No explicit delay: dispatch native input through the activity window.
  await app.drag("id:show-sheet", { x: 0, y: 0 }, { hold: 0 });
  await app.waitFor("Opens: 2, closes: 1, cancels: 1, requests: 1 (swipe)");
  // An outgoing completion must not dismiss the new sheet or emit another Close.
  await app.wait(300);
  await app.drag("id:sheet-gesture", { x: 0, y: 0 });
  await app.waitFor("Sheet hits: 1");
  expect(app.texts()).toContain("Opens: 2, closes: 1, cancels: 1, requests: 1 (swipe)");
});

test("programmatic compact sheet close emits just one Close", async () => {
  const app = await open("./CompactSheetExit.tsx");
  await app.press("id:show-sheet");
  await app.waitFor("Opens: 1, closes: 0, cancels: 0, requests: 0 (none)");
  await app.press("id:close-sheet");
  await app.waitFor("Opens: 1, closes: 1, cancels: 0, requests: 0 (none)");
  await app.wait(300);
  expect(app.texts()).toContain("Opens: 1, closes: 1, cancels: 0, requests: 0 (none)");
  expect(app.texts()).not.toContain("Close sheet");
});
