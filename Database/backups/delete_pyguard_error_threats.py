#!/usr/bin/env python3
"""
Script to delete PyGuard threats with detection_flag = 'error'

This script removes all records from the pyguard_threats collection 
where detection_flag is set to 'error'.

Usage: python delete_pyguard_error_threats.py [--no-confirm]
Location: /home/dev/MaliVerse/Database/backups/
"""

import sys
import os

# Add Monitor database directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../../Monitor/database'))

from mongo_client import PyGuardDBManager


def delete_error_threats(confirm: bool = True) -> dict:
    """
    Delete all threats with detection_flag = 'error'
    
    Args:
        confirm: If True, prompt for confirmation before deletion
        
    Returns:
        Dictionary with deletion statistics
    """
    # Initialize database manager
    db_manager = PyGuardDBManager()
    
    # Query for error threats
    query = {"detection_flag": "error"}
    
    # Get current count of error threats
    error_count = db_manager.threats.count_documents(query)
    total_count = db_manager.threats.count_documents({})
    
    print("\n" + "="*60)
    print("PyGuard Threats - Error Record Deletion")
    print("="*60)
    print(f"  Total threats:       {total_count:,} documents")
    print(f"  Error threats:       {error_count:,} documents")
    print(f"  Will remain:         {total_count - error_count:,} documents")
    print("="*60)
    
    if error_count == 0:
        print("\n✅ No error threats found. Nothing to delete.")
        db_manager.close()
        return {
            'deleted_count': 0,
            'error_count_before': 0,
            'total_count_before': total_count
        }
    
    # Confirm before deletion
    if confirm:
        print(f"\n⚠️  WARNING: This will permanently delete {error_count:,} threats with detection_flag='error'")
        
        response = input("\nAre you sure you want to continue? (yes/no): ").strip().lower()
        if response not in ['yes', 'y']:
            print("\n❌ Operation cancelled.")
            db_manager.close()
            return {
                'deleted_count': 0,
                'error_count_before': error_count,
                'total_count_before': total_count,
                'cancelled': True
            }
    
    # Perform deletion
    print("\n🗑️  Deleting error threats...")
    result = db_manager.threats.delete_many(query)
    deleted_count = result.deleted_count
    
    print(f"  ✓ Deleted {deleted_count:,} error threats")
    
    # Verify deletion
    remaining_errors = db_manager.threats.count_documents(query)
    remaining_total = db_manager.threats.count_documents({})
    
    print("\n" + "="*60)
    print("After Deletion:")
    print("="*60)
    print(f"  Total threats:       {remaining_total:,} documents")
    print(f"  Error threats:       {remaining_errors:,} documents")
    print("="*60)
    
    if remaining_errors == 0:
        print("\n✅ All error threats successfully deleted!\n")
    else:
        print(f"\n⚠️  Warning: {remaining_errors} error threats still remain\n")
    
    # Close connection
    db_manager.close()
    
    return {
        'deleted_count': deleted_count,
        'error_count_before': error_count,
        'total_count_before': total_count,
        'remaining_errors': remaining_errors,
        'remaining_total': remaining_total
    }


def show_error_threats_sample(limit: int = 10):
    """
    Show a sample of error threats before deletion
    
    Args:
        limit: Number of sample records to show
    """
    db_manager = PyGuardDBManager()
    
    query = {"detection_flag": "error"}
    error_threats = list(db_manager.threats.find(query).limit(limit))
    
    if not error_threats:
        print("\n✅ No error threats found.")
        db_manager.close()
        return
    
    print("\n" + "="*60)
    print(f"Sample Error Threats (showing up to {limit}):")
    print("="*60)
    
    for i, threat in enumerate(error_threats, 1):
        print(f"\n{i}. Package: {threat.get('package_name', 'N/A')} v{threat.get('version', 'N/A')}")
        print(f"   ID: {threat.get('_id', 'N/A')}")
        print(f"   Detection Flag: {threat.get('detection_flag', 'N/A')}")
        print(f"   Risk Score: {threat.get('risk_score', 'N/A')}")
        print(f"   Detection Time: {threat.get('detection_time', 'N/A')}")
        
        # Show tool counts
        malicious = threat.get('malicious_tool_count', 0)
        benign = threat.get('benign_tool_count', 0)
        timeout = threat.get('timeout_tool_count', 0)
        error = threat.get('error_tool_count', 0)
        total = threat.get('total_tool_count', 0)
        print(f"   Tools: {malicious}M/{benign}B/{timeout}T/{error}E (total: {total})")
    
    print("\n" + "="*60)
    
    db_manager.close()


def main():
    """Main function with CLI interface"""
    if len(sys.argv) > 1:
        arg = sys.argv[1].lower()
        
        if arg == '--no-confirm':
            # Delete without confirmation
            delete_error_threats(confirm=False)
        elif arg == '--sample' or arg == '-s':
            # Show sample of error threats
            limit = 10
            if len(sys.argv) > 2 and sys.argv[2].isdigit():
                limit = int(sys.argv[2])
            show_error_threats_sample(limit)
        elif arg == '--help' or arg == '-h':
            print("""
Usage: python delete_pyguard_error_threats.py [option]

Options:
  (none)           Delete error threats with confirmation prompt (default)
  --no-confirm     Delete error threats without confirmation
  --sample, -s [N] Show N sample error threats (default: 10)
  --help, -h       Show this help message

Examples:
  python delete_pyguard_error_threats.py              # Delete with confirmation
  python delete_pyguard_error_threats.py --no-confirm # Delete without confirmation
  python delete_pyguard_error_threats.py --sample     # Show 10 sample error threats
  python delete_pyguard_error_threats.py --sample 20  # Show 20 sample error threats

Description:
  This script deletes all records from the pyguard_threats collection 
  where detection_flag is set to 'error'. This is useful for cleaning up
  failed detection attempts that cannot be properly processed.
""")
        else:
            print(f"❌ Unknown option: {arg}")
            print("Use --help for usage information")
            sys.exit(1)
    else:
        # Default: delete with confirmation
        delete_error_threats(confirm=True)


if __name__ == '__main__':
    main()

