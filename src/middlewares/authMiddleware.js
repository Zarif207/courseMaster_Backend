// middleware to authenticate JWT tokens

const jwt = require("jsonwebtoken");
const User = require("../models/User");

const authMiddleware = async (req, res, next) => {
  const header = req.headers.authorization;
  if (!header) {
    return res.status(401).json({ message: "Not authorized" });
  }

  const token = header.startsWith("Bearer ") ? header.split(" ")[1] : header;

  let decoded;
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch {
    return res.status(401).json({ message: "Invalid token" });
  }

  try {
    // make sure the account still exists and has not been banned since the token was issued
    const user = await User.findById(decoded.id).select("isBanned");
    if (!user) {
      return res.status(401).json({ message: "User not found" });
    }
    if (user.isBanned) {
      return res.status(403).json({ message: "Your account has been banned" });
    }
  } catch (err) {
    return next(err);
  }

  req.user = decoded; // { id, role }
  next();
};

module.exports = authMiddleware;
