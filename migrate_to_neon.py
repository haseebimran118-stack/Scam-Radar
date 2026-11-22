from pathlib import Path

from sqlalchemy import create_engine, insert, text
from sqlalchemy.orm import sessionmaker

from src.database.connection import engine as neon_engine
from src.database.schema import MaliciousURL, URLStatusSnapshot


def migrate_database():

    # 1. Connect to local SQLite database
    db_path = Path("data/scam_radar.db").resolve()

    sqlite_engine = create_engine(
        "sqlite:///" + db_path.as_posix()
    )

    LocalSession = sessionmaker(bind=sqlite_engine)
    NeonSession = sessionmaker(bind=neon_engine)

    local = LocalSession()
    neon = NeonSession()

    try:
        # 2. Check local database records
        local_urls = local.query(MaliciousURL).count()
        local_snapshots = local.query(
            URLStatusSnapshot
        ).count()

        print("LOCAL URLs:", local_urls)
        print("LOCAL snapshots:", local_snapshots)

        # 3. Check Neon database
        neon_urls = neon.query(MaliciousURL).count()
        neon_snapshots = neon.query(
            URLStatusSnapshot
        ).count()

        print("NEON URLs before migration:", neon_urls)
        print("NEON snapshots before migration:", neon_snapshots)

        # 4. Stop if Neon already contains records
        if neon_urls != 0 or neon_snapshots != 0:
            raise RuntimeError(
                "Neon is not empty. Migration stopped safely."
            )

        print("\nStarting migration...")

        # 5. Read local records
        urls = local.query(MaliciousURL).order_by(
            MaliciousURL.id
        ).all()

        snapshots = local.query(
            URLStatusSnapshot
        ).order_by(
            URLStatusSnapshot.id
        ).all()

        # 6. Convert URL records into dictionaries
        url_rows = [
            {
                column.name: getattr(record, column.name)
                for column in MaliciousURL.__table__.columns
            }
            for record in urls
        ]

        # 7. Convert snapshot records into dictionaries
        snapshot_rows = [
            {
                column.name: getattr(record, column.name)
                for column in URLStatusSnapshot.__table__.columns
            }
            for record in snapshots
        ]

        # 8. Insert records into Neon
        with neon.begin_nested():

            if url_rows:
                neon.execute(
                    insert(MaliciousURL),
                    url_rows
                )

            if snapshot_rows:
                neon.execute(
                    insert(URLStatusSnapshot),
                    snapshot_rows
                )

            # 9. Reset PostgreSQL ID sequences
            for table in (
                "malicious_urls",
                "url_status_snapshots"
            ):
                neon.execute(
                    text(
                        f"""
                        SELECT setval(
                            pg_get_serial_sequence(
                                '{table}', 'id'
                            ),
                            COALESCE(
                                (SELECT MAX(id) FROM {table}),
                                1
                            ),
                            EXISTS(
                                SELECT 1 FROM {table}
                            )
                        )
                        """
                    )
                )

        # 10. IMPORTANT: Commit the transaction
        neon.commit()

        print("\nMigration committed successfully!")

        # 11. Verify Neon records
        verified_urls = neon.query(
            MaliciousURL
        ).count()

        verified_snapshots = neon.query(
            URLStatusSnapshot
        ).count()

        print("\n========== MIGRATION REPORT ==========")
        print("LOCAL URLs:", local_urls)
        print("NEON URLs:", verified_urls)
        print("LOCAL snapshots:", local_snapshots)
        print("NEON snapshots:", verified_snapshots)

        if (
            verified_urls == local_urls
            and verified_snapshots == local_snapshots
        ):
            print("\nSUCCESS: All records migrated!")
        else:
            print("\nWARNING: Record counts do not match!")

    except Exception:
        neon.rollback()
        raise

    finally:
        local.close()
        neon.close()
        sqlite_engine.dispose()


if __name__ == "__main__":
    migrate_database()