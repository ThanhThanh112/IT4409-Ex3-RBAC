require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem role và quyền của role"],
  ["roles:create", "Tạo role"],
  ["roles:update", "Sửa role, thay bộ quyền của role"],
  ["roles:delete", "Xóa role"],
  ["roles:assign", "Gán / gỡ role cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({ code, resource: code.split(":")[0], action: code.split(":")[1], description }));

const ROLES = [
    { code: "super-admin", name: "Quản trị viên tối cao", isSystem: true, permissions: PERMISSIONS.map((p) => p.code) },
  { code: "user-manager", name: "Quản lý người dùng", isSystem: true, permissions: ["users:read", "users:create", "users:update", "roles:read", "roles:assign", "permissions:read"] },
  { code: "auditor", name: "Kiểm toán viên", isSystem: true, permissions: ["users:read", "roles:read", "permissions:read"] },
  { code: "member", name: "Thành viên", isSystem: true, permissions: [] },
  { code: "random", name: "Ngẫu nhiên", isSystem: false, permissions: ["roles:read", "permissions:read"] },
];

const USERS = [
  { email: "thanh.vt2416610@sis.hust.edu.vn", fullName: "Vũ Tiến Thành", phone: "+84999999999", password: "Admin@2026", roles: ["super-admin"] },
  { email: "hung.pm2416505@sis.hust.edu.vn", fullName: "Phạm Mạnh Hùng", phone: "+8499999999", password: "Manager@2026", roles: ["user-manager"] },
  { email: "binh.vh202416137@sis.hust.edu.vn", fullName: "Vũ Hoà Bình", phone: null, password: "Auditor@2026", roles: ["auditor"] },
  { email: "cuong.dd235283@sis.hust.edu.vn", fullName: "Đỗ Đức Cường", phone: null, password: "Member@2026", roles: ["member"] },
  { email: "ha@sis.hust.edu.vn", fullName: "Người k biết", phone: null, password: "Random@2026", roles: ["random"] }
];

(async () => {
  await mongoose.connect(process.env.MONGODB_URI);
  await Promise.all([Permission.deleteMany({}), Role.deleteMany({}), User.deleteMany({})]);
  await Promise.all([Permission.init(), Role.init(), User.init()]); // tạo unique index
  await Permission.insertMany(PERMISSIONS);
  const roles = await Role.insertMany(ROLES);
  const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));
  for (const u of USERS) {
    await User.create({
      email: u.email, fullName: u.fullName, phone: u.phone ?? null,
      passwordHash: await bcrypt.hash(u.password, 10),
      roles: u.roles.map((code) => roleId[code]),
    });
  }
  console.log(`Đã tạo ${PERMISSIONS.length} quyền, ${roles.length} role, ${USERS.length} người dùng.`);
  await mongoose.disconnect();
})().catch(async (err) => {
  console.error(err);
  await mongoose.disconnect();
  process.exit(1);
});