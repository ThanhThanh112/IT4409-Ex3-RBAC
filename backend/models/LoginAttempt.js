const mongoose = require("mongoose");

const loginAttemptSchema = new mongoose.Schema({
    _id: String, // mã băm của cặp IP và email đã chuẩn hóa
    failures: { type: Number, required: true },
    expiresAt: { type: Date, required: true, expires: 0 },
});

module.exports = mongoose.model("LoginAttempt", loginAttemptSchema);
