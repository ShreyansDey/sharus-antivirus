-- =============================================================================
-- SHARUS ANTIVIRUS - PostgreSQL Database Setup
-- =============================================================================

-- Step 1: Create the signatures table
CREATE TABLE IF NOT EXISTS threat_signatures (
    id SERIAL PRIMARY KEY,
    sha256_hash VARCHAR(64) UNIQUE NOT NULL,
    threat_name VARCHAR(64) NOT NULL,
    severity INTEGER NOT NULL,
    malware_type VARCHAR(32) DEFAULT 'Trojan',
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Step 2: Create index for fast hash lookups
CREATE INDEX IF NOT EXISTS idx_threat_hash ON threat_signatures (sha256_hash);

-- Step 3: Insert known malware signatures
INSERT INTO threat_signatures (sha256_hash, threat_name, severity, malware_type, description)
VALUES
    ('52bb02222c3d23f20257aea56459405c950463523edcc7e891d165e8509b0105', 'Trojan.Simulated.Dropper', 3, 'Simulation', 'Test sample without newline'),
    ('fd8176cedf68467ac530f98913cfe081d5150f88e69e4095b579e90d7573eddb', 'Trojan.Simulated.Dropper', 3, 'Simulation', 'Test sample with newline'),
    ('24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c', 'Ransomware.WannaCry', 3, 'Ransomware', 'WannaCry EternalBlue exploit'),
    ('4de943ac30dc65163f5ee9775f28f328db15bc828da1b94d80a133df16e91040', 'Trojan.Emotet', 2, 'Trojan', 'Emotet banking trojan'),
    ('92f5b6342676b6279f6ca8c764ee71115deab9cfc69438927a421de72ffc4155', 'Worm.Stuxnet', 3, 'Worm', 'Stuxnet industrial worm'),
    ('c66657c9172bfdb07a976c66cf13a68cf9698d248b61c9e830e70bc650e82c5d', 'Ransomware.LockBit3', 3, 'Ransomware', 'LockBit 3.0 encryptor')
ON CONFLICT (sha256_hash) DO NOTHING;

-- Step 4: Verify the table contents
SELECT id, threat_name, severity, sha256_hash FROM threat_signatures;
