const db = require('./db');

function findUser(name) {
  return db.query("SELECT * FROM users WHERE name = '" + name + "'");
}

module.exports = { findUser };
