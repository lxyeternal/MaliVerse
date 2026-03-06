#!/usr/bin/env python3
"""
Script to delete PyGuard error records from both threats and details collections

This script removes:
- pyguard_threats: records where detection_flag = 'error'
- pyguard_details: records where result = 3 (error/timeout)

Usage: python delete_pyguard_error_threats.py [--no-confirm]
Location: /home/dev/MaliVerse/Database/backups/
"""

import sys
import os

# Add PkgMonitor database directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../../PkgMonitor/database'))

from mongo_client import PyGuardDBManager


def delete_error_threats(confirm: bool = True) -> dict:
    """
    Delete all error records from both pyguard_threats and pyguard_details

    Args:
        confirm: If True, prompt for confirmation before deletion

    Returns:
        Dictionary with deletion statistics
    """
    # Initialize database manager
    db_manager = PyGuardDBManager()

    # Query for error threats and details
    threats_query = {"detection_flag": "error"}
    details_query = {"result": 3}  # result=3 means error/timeout

    # Get current counts
    threats_error_count = db_manager.threats.count_documents(threats_query)
    threats_total_count = db_manager.threats.count_documents({})
    details_error_count = db_manager.details.count_documents(details_query)
    details_total_count = db_manager.details.count_documents({})

    total_error_count = threats_error_count + details_error_count

    print("\n" + "="*60)
    print("PyGuard Error Record Deletion")
    print("="*60)
    print("\npyguard_threats:")
    print(f"  Total:       {threats_total_count:,} documents")
    print(f"  Errors:      {threats_error_count:,} documents (detection_flag='error')")
    print(f"  Will remain: {threats_total_count - threats_error_count:,} documents")
    print("\npyguard_details:")
    print(f"  Total:       {details_total_count:,} documents")
    print(f"  Errors:      {details_error_count:,} documents (result=3)")
    print(f"  Will remain: {details_total_count - details_error_count:,} documents")
    print("\n" + "="*60)
    print(f"Total errors to delete: {total_error_count:,} documents")
    print("="*60)

    if total_error_count == 0:
        print("\n✅ No error records found. Nothing to delete.")
        db_manager.close()
        return {
            'threats_deleted': 0,
            'details_deleted': 0,
            'total_deleted': 0
        }

    # Confirm before deletion
    if confirm:
        print(f"\n⚠️  WARNING: This will permanently delete {total_error_count:,} error records")

        response = input("\nAre you sure you want to continue? (yes/no): ").strip().lower()
        if response not in ['yes', 'y']:
            print("\n❌ Operation cancelled.")
            db_manager.close()
            return {
                'threats_deleted': 0,
                'details_deleted': 0,
                'total_deleted': 0,
                'cancelled': True
            }

    # Perform deletion - threats
    print("\n🗑️  Deleting error records...")

    threats_result = db_manager.threats.delete_many(threats_query)
    threats_deleted = threats_result.deleted_count
    print(f"  ✓ Deleted {threats_deleted:,} from pyguard_threats")

    # Perform deletion - details
    details_result = db_manager.details.delete_many(details_query)
    details_deleted = details_result.deleted_count
    print(f"  ✓ Deleted {details_deleted:,} from pyguard_details")

    # Verify deletion
    remaining_threats_errors = db_manager.threats.count_documents(threats_query)
    remaining_threats_total = db_manager.threats.count_documents({})
    remaining_details_errors = db_manager.details.count_documents(details_query)
    remaining_details_total = db_manager.details.count_documents({})

    print("\n" + "="*60)
    print("After Deletion:")
    print("="*60)
    print(f"pyguard_threats:  {remaining_threats_total:,} total, {remaining_threats_errors:,} errors")
    print(f"pyguard_details:  {remaining_details_total:,} total, {remaining_details_errors:,} errors")
    print("="*60)

    total_remaining_errors = remaining_threats_errors + remaining_details_errors
    if total_remaining_errors == 0:
        print("\n✅ All error records successfully deleted!\n")
    else:
        print(f"\n⚠️  Warning: {total_remaining_errors} error records still remain\n")

    # Close connection
    db_manager.close()

    return {
        'threats_deleted': threats_deleted,
        'details_deleted': details_deleted,
        'total_deleted': threats_deleted + details_deleted,
        'remaining_threats_errors': remaining_threats_errors,
        'remaining_details_errors': remaining_details_errors
    }


def show_error_threats_sample(limit: int = 10):
    """
    Show a sample of error records from both collections

    Args:
        limit: Number of sample records to show per collection
    """
    db_manager = PyGuardDBManager()

    # Show error threats
    threats_query = {"detection_flag": "error"}
    error_threats = list(db_manager.threats.find(threats_query).limit(limit))

    print("\n" + "="*60)
    print(f"Sample Error Threats (showing up to {limit}):")
    print("="*60)

    if not error_threats:
        print("  No error threats found.")
    else:
        for i, threat in enumerate(error_threats, 1):
            print(f"\n{i}. Package: {threat.get('package_name', 'N/A')} v{threat.get('version', 'N/A')}")
            print(f"   ID: {threat.get('_id', 'N/A')}")
            print(f"   Detection Flag: {threat.get('detection_flag', 'N/A')}")
            print(f"   Detection Time: {threat.get('detection_time', 'N/A')}")

    # Show error details
    details_query = {"result": 3}
    error_details = list(db_manager.details.find(details_query).limit(limit))

    print("\n" + "="*60)
    print(f"Sample Error Details (showing up to {limit}):")
    print("="*60)

    if not error_details:
        print("  No error details found.")
    else:
        for i, detail in enumerate(error_details, 1):
            print(f"\n{i}. Package: {detail.get('package_name', 'N/A')} v{detail.get('version', 'N/A')}")
            print(f"   Tool: {detail.get('tool_name', 'N/A')}")
            print(f"   Result: {detail.get('result', 'N/A')}")
            print(f"   Detection Time: {detail.get('detection_time', 'N/A')}")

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
  (none)           Delete error records with confirmation prompt (default)
  --no-confirm     Delete error records without confirmation
  --sample, -s [N] Show N sample error records (default: 10)
  --help, -h       Show this help message

Examples:
  python delete_pyguard_error_threats.py              # Delete with confirmation
  python delete_pyguard_error_threats.py --no-confirm # Delete without confirmation
  python delete_pyguard_error_threats.py --sample     # Show 10 sample error records
  python delete_pyguard_error_threats.py --sample 20  # Show 20 sample error records

Description:
  This script deletes error records from both collections:
  - pyguard_threats: where detection_flag = 'error'
  - pyguard_details: where result = 3 (error/timeout)

  This is useful for cleaning up failed detection attempts
  (e.g., when PyGuard API was unavailable).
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

