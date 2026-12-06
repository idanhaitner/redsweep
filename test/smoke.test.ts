import { expect, test } from "vitest";
import { VERSION } from "../src/version.js";

test("VERSION is semver", () => {
  expect(VERSION).toMatch(/^\d+\.\d+\.\d+$/);
});
