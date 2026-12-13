const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Session = require("../models/Session");
const LoginAttempt = require("../models/LoginAttempt");
const { authenticate } = require("../middleware/auth");
const { fail, detail, notAllowedFields, userView } = require("../utils/http");
const { checkPassword, checkProfileFields } = require("../utils/users");
const { hashToken, issueTokens } = require("../utils/tokens");

const router = express.Router();
const MAX_FAILURES = Number(process.env.LOGIN_MAX_FAILURES || 5);
const WINDOW_SECONDS = Number(process.env.LOGIN_WINDOW_SECONDS || 500);

function tooManyAttempts(res, expiresAt) {
  const seconds = Math.max(1, Math.ceil((expiresAt - Date.now()) / 1000));
  res.set("Retry-After", String(seconds));
  return fail(res, 429, "TOO_MANY_ATTEMPTS", `Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ${seconds} giây.`);
}

async function refreshTokens(req, res) {
  const { refreshToken } = req.body;
  const details = notAllowedFields(req.body, ["grantType", "refreshToken"]);
  if (typeof refreshToken !== "string" || !refreshToken)
    details.push(detail("refreshToken", "REQUIRED", "Thiếu refresh token."));
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const filter = { refreshHash: hashToken(refreshToken), expiresAt: { $gt: new Date() } };
  const session = await Session.findOne(filter).populate("user", "status");
  if (!session?.user || session.user.status === "deleted")
    return fail(res, 401, "INVALID_TOKEN", "Refresh token không còn hiệu lực.");
  if (session.user.status === "locked") return fail(res, 403, "ACCOUNT_LOCKED", "Tài khoản đã bị khóa.");

  // Đổi cả hai token trong cùng một lần ghi. Chỉ một yêu cầu có thể dùng refresh token cũ.
  const tokens = issueTokens(session.user._id);
  const result = await Session.updateOne(filter, { $set: tokens.session });
  if (!result.matchedCount) return fail(res, 401, "INVALID_TOKEN", "Refresh token không còn hiệu lực.");
  res.json(tokens.response);
}

router.post("/auth/tokens", async (req, res) => {
  res.set("Cache-Control", "no-store");
  const { grantType, email, password } = req.body || {};
  if (grantType === "refresh_token") return refreshTokens(req, res);

  const details = notAllowedFields(req.body, ["grantType", "email", "password"]);
  if (grantType !== "password") details.push(detail("grantType", "UNSUPPORTED", "grantType phải là 'password' hoặc 'refresh_token'."));
  if (typeof email !== "string" || !email.trim()) details.push(detail("email", "REQUIRED", "Thiếu email."));
  if (typeof password !== "string" || !password) details.push(detail("password", "REQUIRED", "Thiếu mật khẩu."));
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const normalizedEmail = email.trim().toLowerCase();
  const key = hashToken(`${req.ip}|${normalizedEmail}`);
  const attempt = await LoginAttempt.findById(key);
  if (attempt && attempt.expiresAt <= Date.now()) {
    await LoginAttempt.deleteOne({ _id: key, expiresAt: attempt.expiresAt });
  } else if (attempt && attempt.failures >= MAX_FAILURES) {
    return tooManyAttempts(res, attempt.expiresAt);
  }

  const user = await User.findOne({ email: normalizedEmail, status: { $ne: "deleted" } }).select("+passwordHash");
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    const failed = await LoginAttempt.findOneAndUpdate({ _id: key }, {
      $inc: { failures: 1 },
      $setOnInsert: { expiresAt: new Date(Date.now() + WINDOW_SECONDS * 1000) },
    }, { upsert: true, returnDocument: "after" });
    if (failed.failures > MAX_FAILURES) return tooManyAttempts(res, failed.expiresAt);
    return fail(res, 401, "INVALID_CREDENTIALS", "Email hoặc mật khẩu không đúng.");
  }
  if (user.status === "locked") return fail(res, 403, "ACCOUNT_LOCKED", "Tài khoản đã bị khóa.");

  const tokens = issueTokens(user._id);
  const session = await Session.create(tokens.session);
  // Không cấp phiên nếu mật khẩu hoặc trạng thái vừa đổi trong lúc bcrypt đang chạy.
  const result = await User.updateOne(
    { _id: user._id, status: "active", passwordHash: user.passwordHash },
    { $set: { lastLoginAt: new Date() } }
  );
  if (!result.matchedCount) {
    await session.deleteOne();
    return fail(res, 401, "INVALID_CREDENTIALS", "Email hoặc mật khẩu không đúng.");
  }
  if (attempt) await LoginAttempt.deleteOne({ _id: key });
  res.json(tokens.response);
});

router.delete("/auth/tokens/current", authenticate, async (req, res) => {
  await Session.deleteOne({ _id: req.sessionId });
  res.status(204).end();
});

function myProfile(req) {
  return { ...userView(req.user), permissions: [...req.permissions].sort() };
}

router.get("/me", authenticate, (req, res) => res.json(myProfile(req)));

router.patch("/me", authenticate, async (req, res) => {
  const body = req.body || {};
  const fields = ["fullName", "phone", "email"];
  const details = notAllowedFields(body, fields);
  if (!Object.keys(body).length)
    return fail(res, 400, "VALIDATION_ERROR", "Cần gửi ít nhất một trường hồ sơ để cập nhật.");
  checkProfileFields(body, details);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  for (const field of fields) if (field in body) req.user[field] = body[field];
  await req.user.save(); // schema chuẩn hóa email, unique index chặn cả email đã xóa mềm
  res.json(myProfile(req));
});

router.put("/me/password", authenticate, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  const details = notAllowedFields(req.body, ["currentPassword", "newPassword"]);
  if (typeof currentPassword !== "string" || !currentPassword)
    details.push(detail("currentPassword", "REQUIRED", "Nhập mật khẩu hiện tại."));
  checkPassword(newPassword, "newPassword", details);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

  const user = await User.findOne({ _id: req.user._id, status: "active" }).select("+passwordHash");
  if (!user) return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập không còn hiệu lực.");
  if (!(await bcrypt.compare(currentPassword, user.passwordHash)))
    return fail(res, 400, "VALIDATION_ERROR", "Mật khẩu hiện tại không đúng.", [
      detail("currentPassword", "INVALID_VALUE", "Mật khẩu hiện tại không đúng."),
    ]);

  const passwordHash = await bcrypt.hash(newPassword, 10);
  const result = await User.updateOne({ _id: user._id, passwordHash: user.passwordHash }, { $set: { passwordHash } });
  if (!result.matchedCount) return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập không còn hiệu lực.");
  await Session.deleteMany({ user: user._id });
  res.status(204).end();
});

module.exports = router;
