const User = require("../models/User");
const { detail, fail, isObjectId, parsePaging, parseSort, escapeRegex, pageMeta, userView } = require("./http");

const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// Ghi lỗi vào details nếu mật khẩu bị bỏ trống hoặc quá yếu.
function checkPassword(password, field, details) {
  if (!password) details.push(detail(field, "REQUIRED", "Mật khẩu không được để trống."));
  else if (typeof password !== "string" || !PASSWORD_RE.test(password))
    details.push(detail(field, "WEAK_PASSWORD", "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."));
}

// Kiểm tra kiểu dữ liệu của email, họ tên và số điện thoại. Dùng null để xóa số điện thoại.
function checkProfileFields(body, details) {
  if ("email" in body && typeof body.email !== "string")
    details.push(detail("email", "INVALID_TYPE", "Email phải là chuỗi."));
  if ("fullName" in body && typeof body.fullName !== "string")
    details.push(detail("fullName", "INVALID_TYPE", "Họ tên phải là chuỗi."));
  if (body.phone != null && typeof body.phone !== "string")
    details.push(detail("phone", "INVALID_TYPE", "Số điện thoại phải là chuỗi hoặc null."));
  if (body.phone === "")
    details.push(detail("phone", "INVALID_VALUE", "Hãy dùng null nếu không có số điện thoại."));
}

// Tìm kiếm, lọc, sắp xếp và phân trang danh sách người dùng chưa bị xóa.
async function listUsers(req, res) {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "-createdAt", ["fullName", "email", "createdAt", "lastLoginAt"], details);
  if (q.status && !["active", "locked"].includes(q.status)) details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  if (q.roleId !== undefined && !isObjectId(q.roleId))
    details.push(detail("roleId", "INVALID_VALUE", "roleId không hợp lệ."));
  if (q.q !== undefined && (typeof q.q !== "string" || q.q.trim().length < 2))
    details.push(detail("q", "INVALID_VALUE", "q phải có tối thiểu 2 ký tự."));
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);

  const filter = { status: q.status || { $ne: "deleted" } };
  if (req.role) filter.roles = req.role._id;
  else if (q.roleId) filter.roles = q.roleId;
  if (q.q) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }

  const [items, totalItems] = await Promise.all([
    User.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit).populate("roles"),
    User.countDocuments(filter),
  ]);
  res.json({ data: items.map(userView), meta: pageMeta(page, limit, totalItems) });
}

module.exports = { checkPassword, checkProfileFields, listUsers };
