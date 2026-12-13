const { createHash, randomBytes } = require("node:crypto");
const jwt = require("jsonwebtoken");

const ACCESS_TTL = Number(process.env.ACCESS_TOKEN_TTL || 3600);
const REFRESH_TTL = Number(process.env.REFRESH_TOKEN_TTL || 604800);
const hashToken = (token) => createHash("sha256").update(token).digest("hex");

function issueTokens(userId) {
  // Hai lần đăng nhập trong cùng một giây vẫn có token riêng, payload chỉ định danh bằng sub.
  const accessToken = jwt.sign({ sub: String(userId) }, process.env.JWT_SECRET, {
    expiresIn: ACCESS_TTL,
    header: { nonce: randomBytes(16).toString("hex") },
  });
  const refreshToken = randomBytes(32).toString("hex");
  return {
    response: { tokenType: "Bearer", accessToken, expiresIn: ACCESS_TTL, refreshToken },
    session: {
      user: userId,
      accessHash: hashToken(accessToken),
      refreshHash: hashToken(refreshToken),
      expiresAt: new Date(Date.now() + REFRESH_TTL * 1000),
    },
  };
}

module.exports = { hashToken, issueTokens };
