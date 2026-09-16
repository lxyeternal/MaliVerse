#!/bin/bash

# Set MongoDB host (default to localhost if not set)
MONGO_HOST=${MONGO_HOST:-localhost}

# Wait for MongoDB to start
echo "⏳ Waiting for MongoDB to start at ${MONGO_HOST}..."
until mongosh --host ${MONGO_HOST} --eval "print(\"MongoDB connection successful\")" > /dev/null 2>&1; do
    sleep 1
done

echo "✅ MongoDB started!"

# Restore intelliradar database from the backup data
# mongorestore will automatically:
# - Create all collections
# - Restore all indexes (from .metadata.json files)
# - Import all data
if [ -d "/backups/intelliradar" ]; then
    echo "📦 Restoring intelliradar database from backup..."
    # Dumps made by Database/backups/local_backup.sh are gzip'd (*.bson.gz); older
    # dumps were plain. Detect and pass --gzip accordingly.
    GZ_FLAG=""
    if ls /backups/intelliradar/*.bson.gz >/dev/null 2>&1; then GZ_FLAG="--gzip"; fi
    mongorestore --host ${MONGO_HOST} --db intelliradar $GZ_FLAG /backups/intelliradar/ --drop
    echo "✅ Database restoration completed!"
    
    # Show what was restored
    echo ""
    echo "📊 Restored collections:"
    mongosh --host ${MONGO_HOST} intelliradar --quiet --eval "
    db.getCollectionNames().forEach(function(name) {
      var count = db[name].countDocuments();
      print('   - ' + name + ': ' + count + ' documents');
    });
    "
else
    echo "❌ Backup data not found at /backups/intelliradar"
    exit 1
fi

# Create SkillGuard collections and indexes (if not already exist from backup)
echo ""
echo "📦 Creating SkillGuard collections and indexes..."
mongosh --host ${MONGO_HOST} intelliradar --quiet --eval "
// skillguard_threats
if (!db.getCollectionNames().includes('skillguard_threats')) {
  db.createCollection('skillguard_threats');
}
db.skillguard_threats.createIndex({ 'sg_id': 1 }, { unique: true });
db.skillguard_threats.createIndex({ 'id': 1, 'updated_at_version': 1 }, { unique: true });
db.skillguard_threats.createIndex({ 'id': 1 });
db.skillguard_threats.createIndex({ 'name': 1 });
db.skillguard_threats.createIndex({ 'author': 1 });
db.skillguard_threats.createIndex({ 'detection_flag': 1 });
db.skillguard_threats.createIndex({ 'risk_score': -1 });
db.skillguard_threats.createIndex({ 'discovered_at': -1 });
db.skillguard_threats.createIndex({ 'download_status': 1 });
db.skillguard_threats.createIndex({ 'detection_status': 1 });
db.skillguard_threats.createIndex({ 'platform': 1 });
db.skillguard_threats.createIndex({ 'category': 1 });
print('   - skillguard_threats: OK');

// skillguard_details
if (!db.getCollectionNames().includes('skillguard_details')) {
  db.createCollection('skillguard_details');
}
db.skillguard_details.createIndex({ 'sg_id': 1 });
db.skillguard_details.createIndex({ 'id': 1, 'updated_at_version': 1 });
db.skillguard_details.createIndex({ 'tool_name': 1 });
db.skillguard_details.createIndex({ 'result': 1 });
db.skillguard_details.createIndex({ 'detection_time': -1 });
print('   - skillguard_details: OK');

// skillguard_tasks
if (!db.getCollectionNames().includes('skillguard_tasks')) {
  db.createCollection('skillguard_tasks');
}
db.skillguard_tasks.createIndex({ 'task_type': 1 });
db.skillguard_tasks.createIndex({ 'status': 1 });
db.skillguard_tasks.createIndex({ 'timestamp': -1 });
db.skillguard_tasks.createIndex({ 'metadata.task_id': 1 });
print('   - skillguard_tasks: OK');

print('');
print('SkillGuard collections ready!');
"

# Create articles collection and indexes
echo ""
echo "📦 Creating articles collection and indexes..."
mongosh --host ${MONGO_HOST} intelliradar --quiet --eval "
if (!db.getCollectionNames().includes('articles')) {
  db.createCollection('articles');
}
db.articles.createIndex({ 'slug': 1 }, { unique: true });
db.articles.createIndex({ 'status': 1 });
db.articles.createIndex({ 'created_at': -1 });
db.articles.createIndex({ 'published_at': -1 });
db.articles.createIndex({ 'category': 1 });
print('   - articles: OK');
"

echo ""
echo "📊 All collections:"
mongosh --host ${MONGO_HOST} intelliradar --quiet --eval "
db.getCollectionNames().forEach(function(name) {
  var count = db[name].countDocuments();
  print('   - ' + name + ': ' + count + ' documents');
});
"

echo ""
echo "🎉 Database initialization completed!"
