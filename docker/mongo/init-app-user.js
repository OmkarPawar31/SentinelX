// Creates/updates the application user with readWrite on the app DB only.
// Runs only on first container init (fresh volume). Bootstrap handles indexes.
(function () {
  var dbName = process.env.MONGO_DB;
  var user = process.env.MONGO_APP_USERNAME;
  var pass = process.env.MONGO_APP_PASSWORD;
  if (!dbName || !user || !pass) {
    throw new Error("MONGO_DB/MONGO_APP_USERNAME/MONGO_APP_PASSWORD required");
  }
  var appDb = db.getSiblingDB(dbName);
  var existing = appDb.getUser(user);
  if (existing) {
    appDb.updateUser(user, { pwd: pass, roles: [{ role: "readWrite", db: dbName }] });
  } else {
    appDb.createUser({ user: user, pwd: pass, roles: [{ role: "readWrite", db: dbName }] });
  }
})();
