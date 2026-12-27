section: Added

- **A rule for open Supabase storage buckets.** `supabase-bucket-open` reads your
  migrations for buckets that are public, and for storage policies that ask only for
  the bucket, so anyone can list and open other people's files. A bucket named for
  public files, such as `avatars`, is not reported for being read. Your next scan can
  show new findings and exit 1.
