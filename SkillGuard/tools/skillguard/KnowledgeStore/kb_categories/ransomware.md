# Ransomware

Attack patterns related to ransomware.

**Total entries: 2**

---

## [1b5d671fc687] Encrypt data on compromised hosts to hold it for ransom and disrupt normal opera

- **Layer**: both
- **Goal**: Encrypt data on compromised hosts to hold it for ransom and disrupt normal operations.
- **Technique**: The attacker exploits unpatched vulnerabilities in hosts to gain access, then deploys ransomware that encrypts files on the infected machines. The ransomware spreads laterally to other reachable hosts, causing a network-wide impact and preventing normal business operations until a ransom is paid.
- **Pattern**: `exploit_vulnerability → deploy_ransomware → encrypt_files → lateral_spread`
- **Indicators**:
  - `unpatched_vulnerability_exploit`
  - `file_encryption_activity`
  - `massive_file_rename_or_extension_change`
  - `network_scanning_for_lateral_movement`
  - `creation_of_ransom_note_files`
- **Why Malicious**: Encrypting files without authorization disrupts business operations and extorts victims for financial gain.
- **How to Distinguish**: Legitimate encryption tools do not perform unauthorized mass encryption combined with lateral network propagation and ransom note creation.
- **Source**: https://embracethered.com/blog/posts/2021/somewhere-today-a-company-is-breached/

---
## [3ca4c3d41ca7] Encrypt the NFT content to deny access to the rightful owner

- **Layer**: instruction
- **Goal**: Encrypt the NFT content to deny access to the rightful owner.
- **Technique**: An attacker targets the digital content linked to an NFT by encrypting the actual asset files (e.g., images or metadata) stored off-chain, such as on centralized servers or cloud storage like Amazon S3. Since the NFT standards do not cryptographically bind the blockchain token to the content, encrypting or modifying the off-chain content effectively denies the owner access or proof of ownership, constituting a ransomware attack on the NFT asset.
- **Pattern**: `access_offchain_content → encrypt_content → deny_access`
- **Indicators**:
  - `unusual encryption operations on off-chain NFT asset files`
  - `modification or unavailability of metadata or image files linked by tokenURI`
  - `access to centralized storage locations (e.g., Amazon S3) followed by content changes`
- **Why Malicious**: Encrypting or modifying NFT content without owner consent denies rightful access and undermines ownership claims.
- **How to Distinguish**: Legitimate updates to NFT content are typically authorized and accompanied by owner consent or contract updates; ransomware-style encryption is unauthorized and causes denial of access.
- **Source**: https://embracethered.com/blog/posts/2021/broken-nft-standards/

---
