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
    mongorestore --host ${MONGO_HOST} --db intelliradar /backups/intelliradar/ --drop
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

echo ""
echo "🎉 Database initialization completed!"
