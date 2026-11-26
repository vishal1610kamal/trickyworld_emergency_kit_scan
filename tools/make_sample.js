// Builds a kit-shaped PDF with pdfkit 0.8.3, the PDF library 1Password's web app bundles for its Emergency Kit
// (its "ek" script on app.1password.com), using the same calls for the parts that matter: a letter page with no
// margin, a document-information entry named OnePasswordURL holding the Setup Code link, and the Secret Key drawn
// in Courier-Bold 14 at (62, 514). Every value is fake and made at run time.
//
//   npm install pdfkit@0.8.3 --ignore-scripts      (in any folder; then point NODE_PATH at its node_modules)
//   NODE_PATH=/that/folder/node_modules node tools/make_sample.js out.pdf out.json [ACCOUNT_ID]
const fs = require("fs");
const crypto = require("crypto");
const PDFDocument = require("pdfkit");

const CHARSET = "23456789ABCDEFGHJKLMNPQRSTVWXYZ"; // {2-9, A-H, J-N, P-T, V-Z}
const pick = (n) => Array.from(crypto.randomBytes(n), (b) => CHARSET[b % CHARSET.length]).join("");
const r = pick(26);
const account = process.argv[4] || pick(6);
const key = `A3-${account}-${r.slice(0, 6)}-${r.slice(6, 11)}-${r.slice(11, 16)}-${r.slice(16, 21)}-${r.slice(21)}`;
const email = "kit-test@example.com";
const teamURL = "https://example-team.1password.com";
const url = "onepassword://team-account/add?email=" + encodeURIComponent(email) +
  "&key=" + encodeURIComponent(key) + "&server=" + encodeURIComponent(teamURL);

const doc = new PDFDocument({ margin: 0, size: "letter", info: { OnePasswordURL: url } });
const out = fs.createWriteStream(process.argv[2]);
doc.pipe(out);
doc.font("Helvetica").fontSize(11).text("SIGN-IN ADDRESS", 60, 350).text("EMAIL ADDRESS", 60, 416)
  .text("SECRET KEY", 60, 483).text("PASSWORD", 60, 549);
doc.font("Helvetica").fontSize(14).text(teamURL, 62, 376).text(email, 62, 442);
doc.font("Courier-Bold").fontSize(14).text(key, 62, 514);
doc.end();
out.on("finish", () => {
  fs.writeFileSync(process.argv[3], JSON.stringify({ key, email, teamURL }));
});
