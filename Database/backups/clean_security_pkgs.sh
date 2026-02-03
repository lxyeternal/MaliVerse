#!/bin/bash
# Clean up -security*.tgz packages from IntelliRadar npm downloads
# Deletes from inside out: tgz → empty version dir → empty package dir → empty @scope dir

BASE="/home/dev/MaliVerse/Packages/IntelliRadar/npm"

echo "=== Scanning $BASE ==="
echo ""

# Collect files to delete
files=$(find "$BASE" -name "*-security*.tgz" -type f)
count=$(echo "$files" | grep -c . 2>/dev/null || echo 0)

if [ "$count" -eq 0 ] || [ -z "$files" ]; then
    echo "Found 0 security tgz files"
    echo "Nothing to clean"
    exit 0
fi

echo "Found $count security tgz files:"
echo ""
echo "$files" | head -20
if [ "$count" -gt 20 ]; then
    echo "... and $((count - 20)) more"
fi

# Calculate total size
total_size=$(echo "$files" | xargs du -ch 2>/dev/null | tail -1 | cut -f1)
echo ""
echo "Total size: $total_size"

# Count unique packages and versions
pkg_count=$(echo "$files" | xargs -I{} dirname {} | xargs -I{} dirname {} | sort -u | wc -l)
ver_count=$(echo "$files" | xargs -I{} dirname {} | sort -u | wc -l)
echo "Packages affected: $pkg_count"
echo "Versions affected: $ver_count"

# Ask for confirmation
echo ""
read -p "Delete these $count files? (yes/no): " confirm

if [ "$confirm" != "yes" ]; then
    echo "Aborted"
    exit 0
fi

# Step 1: Delete -security*.tgz files
echo ""
echo "Step 1: Deleting tgz files..."
deleted=$(find "$BASE" -name "*-security*.tgz" -type f -delete -print | wc -l)
echo "Deleted $deleted tgz files"

# Step 2: Delete empty version directories
echo ""
echo "Step 2: Cleaning empty version dirs..."
empty_ver=$(find "$BASE" -mindepth 2 -type d -empty -delete -print | wc -l)
echo "Deleted $empty_ver empty version dirs"

# Step 3: Delete empty package directories (and empty @scope dirs)
echo ""
echo "Step 3: Cleaning empty package/scope dirs..."
empty_pkg=$(find "$BASE" -mindepth 1 -type d -empty -delete -print | wc -l)
echo "Deleted $empty_pkg empty package/scope dirs"

# Summary after cleanup
echo ""
echo "=== Summary ==="
remaining_files=$(find "$BASE" -name "*.tgz" -type f | wc -l)
# Count versions = parent dirs of tgz files (deduplicated)
remaining_versions=$(find "$BASE" -name "*.tgz" -type f -exec dirname {} \; | sort -u | wc -l)
# Count packages = parent of version dirs, considering @scope/pkg structure
remaining_packages=$(find "$BASE" -name "*.tgz" -type f -exec dirname {} \; | xargs -I{} dirname {} | sort -u | wc -l)
echo "Remaining tgz files: $remaining_files"
echo "Remaining versions: $remaining_versions"
echo "Remaining packages: $remaining_packages"

echo ""
echo "=== Done ==="
