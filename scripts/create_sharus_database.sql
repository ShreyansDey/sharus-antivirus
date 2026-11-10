-- =============================================================================
-- SHARUS ANTIVIRUS - Database & Dedicated User Creation Script
-- -----------------------------------------------------------------------------
-- Run this script in pgAdmin under the default postgres connection.
-- It creates a dedicated, isolated database and user for Sharus Antivirus.
-- =============================================================================

-- 1. Create dedicated user
CREATE USER sharus_admin WITH PASSWORD 'sharus_secure_pass123';

-- 2. Create isolated database
CREATE DATABASE sharus_db 
    WITH OWNER = sharus_admin
    ENCODING = 'UTF8';

-- 3. Grant full privileges
GRANT ALL PRIVILEGES ON DATABASE sharus_db TO sharus_admin;

