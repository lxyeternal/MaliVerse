// MaliVerse MongoDB Initialization Script
// Only creates the database and user
// All collections, indexes, and data will be restored from backup

db = db.getSiblingDB('intelliradar');

// Create application user
db.createUser({
  user: 'intelliradar_app',
  pwd: 'app_password_2024',
  roles: [{ role: 'readWrite', db: 'intelliradar' }]
});

print('✅ MongoDB user created! Database will be restored from backup.');
