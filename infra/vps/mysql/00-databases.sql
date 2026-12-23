-- Private history and public projection are separate databases.
CREATE DATABASE IF NOT EXISTS repobeagle_catalog
  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE DATABASE IF NOT EXISTS repobeagle_history
  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
