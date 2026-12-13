const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");
const { listUsers } = require("../utils/users");
const {
  fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort,
  escapeRegex, pageMeta, roleView
} = require("../utils/http");

const router = express.Router();

// Số người dùng (chưa bị xóa) đang mang role
const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

// Kiểm tra mảng mã quyền: đúng kiểu và tồn tại trong danh mục
async function checkPermissionList(perms) {
  if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string"))
    return { status: 400, code: "VALIDATION_ERROR", details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")] };
  const known = new Set((await Permission.find({ code: { $in: perms } })).map((p) => p.code));
  const unknown = perms.filter((p) => !known.has(p));
  if (unknown.length)
    return { status: 400, code: "PERMISSION_NOT_FOUND", details: unknown.map((p) => detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)) };
  return null;
}

function checkRoleFields(body, details) {
  if ("name" in body && typeof body.name !== "string")
    details.push(detail("name", "INVALID_TYPE", "Tên vai trò phải là chuỗi."));
  if (body.description != null && typeof body.description !== "string")
    details.push(detail("description", "INVALID_TYPE", "Mô tả phải là chuỗi hoặc null."));
}

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

router.get("/", authenticate, requirePermission("roles:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort ?? "name", ["name", "code", "createdAt"], details);
  if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  const filter = {};
  if (q.q) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ name: re }, { code: re }];
  }
  const [roles, totalItems] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const userCounts = await Promise.all(roles.map((r) => countUsers(r._id)));
  const data = roles.map((r, i) => roleView(r, userCounts[i]));
  res.json({ data, meta: pageMeta(page, limit, totalItems) });
});

router.post("/", authenticate, requirePermission("roles:create"), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["code", "name", "description", "permissions"]);
  if (typeof body.code !== "string" || !body.code.trim()) details.push(detail("code", "REQUIRED", "code không được để trống."));
  checkRoleFields(body, details);
  if (body.name === undefined || (typeof body.name === "string" && !body.name.trim()))
    details.push(detail("name", "REQUIRED", "Tên vai trò không được để trống."));
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  const { permissions: requestedPermissions = [] } = body;
  const bad = await checkPermissionList(requestedPermissions);
  if (bad) return fail(res, bad.status, bad.code, "Danh sách quyền không hợp lệ.", bad.details);
  const permissions = [...new Set(requestedPermissions)];
  const missing = missingPermissions(permissions, req.permissions);
  if (missing.length)
    return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể cấp quyền bạn không có: ${missing.join(", ")}.`);
  const code = body.code.trim();
  if (await Role.exists({ code })) return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");
  const role = await Role.create({
    code,
    name: body.name.trim(),
    description: body.description ?? null,
    permissions,
  });
  res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
});

router.get("/:roleId", authenticate, requirePermission("roles:read"), loadRole, async (req, res) => {
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

router.patch("/:roleId", authenticate, requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const notAllowed = notAllowedFields(body, ["name", "description"]);
  if (notAllowed.length) return fail(res, 400, "FIELD_NOT_ALLOWED", "Có trường không được phép cập nhật.", notAllowed);
  const details = [];
  checkRoleFields(body, details);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  for (const k of ["name", "description"]) if (k in body) req.role[k] = body[k];
  await req.role.save();
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

router.delete("/:roleId", authenticate, requirePermission("roles:delete"), loadRole, async (req, res) => {
  if (req.role.isSystem) return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  if ((await countUsers(req.role._id)) > 0) return fail(res, 409, "ROLE_IN_USE", "Vai trò đang được gán cho người dùng.");
  await req.role.deleteOne();
  res.status(204).end();
});

router.get("/:roleId/users", authenticate, requirePermission("roles:read", "users:read"), loadRole, listUsers);

router.get("/:roleId/permissions", authenticate, requirePermission("roles:read"), loadRole, async (req, res) => {
  const items = await Permission.find({ code: { $in: req.role.permissions } }).sort({ resource: 1, code: 1 });
  res.json({
    data: items.map((p) => ({ code: p.code, resource: p.resource, action: p.action, description: p.description })),
    meta: { totalItems: items.length },
  });
});

router.put("/:roleId/permissions", authenticate, requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["permissions"]);
  if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Chỉ được gửi danh sách quyền.", details);
  const bad = await checkPermissionList(body.permissions);
  if (bad) return fail(res, bad.status, bad.code, "Danh sách quyền không hợp lệ.", bad.details);
  if (req.role.isSystem) return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể sửa quyền của vai trò hệ thống.");
  const next = [...new Set(body.permissions)];
  const current = new Set(req.role.permissions);
  const nextSet = new Set(next);
  const added = next.filter((p) => !current.has(p));
  const removed = [...current].filter((p) => !nextSet.has(p));
  const missing = missingPermissions([...added, ...removed], req.permissions);
  if (missing.length)
    return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể thêm hoặc bớt quyền bạn không có: ${missing.join(", ")}.`);
  req.role.permissions = next;
  await req.role.save();
  res.json(roleView(req.role, await countUsers(req.role._id)));
});

module.exports = router;
