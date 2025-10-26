#!/usr/bin/env python3
"""
Script to clear PyGuard MongoDB collections

Usage: python clear_pyguard.py [option]
Location: /home/dev/MaliVerse/Database/backups/
"""

import sys
import os

# Add Monitor database directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../../Monitor/database'))

from mongo_client import PyGuardDBManager
from typing import List, Optional


def clear_collections(collections: Optional[List[str]] = None, confirm: bool = True) -> dict:
    """
    Clear specified MongoDB collections
    
    Args:
        collections: List of collection names to clear. 
                    If None, clears all three collections: 
                    ['pyguard_tasks', 'pyguard_threats', 'pyguard_details']
        confirm: If True, prompt for confirmation before clearing
        
    Returns:
        Dictionary with deletion counts for each collection
    """
    # Initialize database manager
    db_manager = PyGuardDBManager()
    
    # Default to all three collections
    if collections is None:
        collections = ['pyguard_tasks', 'pyguard_threats', 'pyguard_details']
    
    # Validate collection names
    valid_collections = ['pyguard_tasks', 'pyguard_threats', 'pyguard_details']
    for col in collections:
        if col not in valid_collections:
            raise ValueError(f"Invalid collection name: {col}. Must be one of {valid_collections}")
    
    # Get current counts
    print("\n" + "="*60)
    print("Current document counts:")
    print("="*60)
    
    counts_before = {}
    if 'pyguard_tasks' in collections:
        counts_before['pyguard_tasks'] = db_manager.tasks.count_documents({})
        print(f"  pyguard_tasks:   {counts_before['pyguard_tasks']:,} documents")
    
    if 'pyguard_threats' in collections:
        counts_before['pyguard_threats'] = db_manager.threats.count_documents({})
        print(f"  pyguard_threats: {counts_before['pyguard_threats']:,} documents")
    
    if 'pyguard_details' in collections:
        counts_before['pyguard_details'] = db_manager.details.count_documents({})
        print(f"  pyguard_details: {counts_before['pyguard_details']:,} documents")
    
    print("="*60)
    
    # Confirm before deletion
    if confirm:
        print(f"\n⚠️  WARNING: This will delete all documents from the following collections:")
        for col in collections:
            print(f"    - {col}")
        
        response = input("\nAre you sure you want to continue? (yes/no): ").strip().lower()
        if response not in ['yes', 'y']:
            print("\n❌ Operation cancelled.")
            db_manager.close()
            return {}
    
    # Perform deletion
    print("\n🗑️  Clearing collections...")
    results = {}
    
    if 'pyguard_tasks' in collections:
        result = db_manager.tasks.delete_many({})
        results['pyguard_tasks'] = result.deleted_count
        print(f"  ✓ pyguard_tasks:   Deleted {result.deleted_count:,} documents")
    
    if 'pyguard_threats' in collections:
        result = db_manager.threats.delete_many({})
        results['pyguard_threats'] = result.deleted_count
        print(f"  ✓ pyguard_threats: Deleted {result.deleted_count:,} documents")
    
    if 'pyguard_details' in collections:
        result = db_manager.details.delete_many({})
        results['pyguard_details'] = result.deleted_count
        print(f"  ✓ pyguard_details: Deleted {result.deleted_count:,} documents")
    
    print("\n✅ Collections cleared successfully!\n")
    
    # Close connection
    db_manager.close()
    
    return results


def clear_all():
    """Clear all three collections"""
    return clear_collections(confirm=True)


def clear_tasks_only():
    """Clear only pyguard_tasks collection"""
    return clear_collections(['pyguard_tasks'], confirm=True)


def clear_threats_only():
    """Clear only pyguard_threats collection"""
    return clear_collections(['pyguard_threats'], confirm=True)


def clear_details_only():
    """Clear only pyguard_details collection"""
    return clear_collections(['pyguard_details'], confirm=True)


def main():
    """Main function with CLI interface"""
    import sys
    
    if len(sys.argv) > 1:
        arg = sys.argv[1].lower()
        
        if arg == 'all':
            clear_all()
        elif arg == 'tasks':
            clear_tasks_only()
        elif arg == 'threats':
            clear_threats_only()
        elif arg == 'details':
            clear_details_only()
        elif arg == '--help' or arg == '-h':
            print("""
Usage: python clear_collections.py [option]

Options:
  all         Clear all three collections (default)
  tasks       Clear only pyguard_tasks collection
  threats     Clear only pyguard_threats collection
  details     Clear only pyguard_details collection
  --help, -h  Show this help message

Examples:
  python clear_collections.py            # Clear all collections (with confirmation)
  python clear_collections.py all        # Clear all collections
  python clear_collections.py tasks      # Clear only tasks
  python clear_collections.py threats    # Clear only threats
  python clear_collections.py details    # Clear only details
""")
        else:
            print(f"❌ Unknown option: {arg}")
            print("Use --help for usage information")
            sys.exit(1)
    else:
        # Default: clear all collections
        clear_all()


if __name__ == '__main__':
    main()

