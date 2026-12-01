section: Fixed
docs: none, output paths change only on Windows, to the form the docs already show

- **On Windows, secret findings and API routes outside `app/` use forward slashes.**
  A secret finding's file path came out with backslashes, so `penthera fix` never
  planned the move-to-environment fix for it, and a route under an API folder
  read `/api/session\route.ts`. Both now match what Linux and macOS print.
