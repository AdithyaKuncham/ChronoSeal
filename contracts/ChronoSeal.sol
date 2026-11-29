// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title ChronoSeal
 * @notice Core registry and time-gated verification contract for ChronoSeal.
 * @dev Stores paper metadata, hash digests, immutable release time T, authorized centers,
 * and delivery audit events. The contract stores ZERO cryptographic secrets, private keys,
 * key shares, or plaintext data. All contract storage is publicly readable.
 */
contract ChronoSeal is AccessControl {
    // -------------------------------------------------------------------------
    // Roles
    // -------------------------------------------------------------------------

    /// @notice Role permitted to register examination papers and configure authorized centers for their papers.
    bytes32 public constant OWNER_ROLE = keccak256("OWNER_ROLE");

    /// @notice Role assigned to threshold custodian nodes holding Shamir shares off-chain.
    bytes32 public constant CUSTODIAN_ROLE = keccak256("CUSTODIAN_ROLE");

    /// @notice Role assigned to pre-registered examination centers authorized to receive shares.
    bytes32 public constant CENTER_ROLE = keccak256("CENTER_ROLE");

    /// @notice Role assigned to auditors.
    /// @dev AUDITOR_ROLE has no special on-chain write permissions (all chain state and events
    /// are publicly readable). It is provided strictly for off-chain access recognition and dashboard detection.
    bytes32 public constant AUDITOR_ROLE = keccak256("AUDITOR_ROLE");

    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------

    /// @notice Maximum allowed custodian nodes per examination paper to prevent unbounded gas costs.
    uint256 public constant MAX_CUSTODIANS = 20;

    // -------------------------------------------------------------------------
    // Structs
    // -------------------------------------------------------------------------

    /// @notice Metadata and parameters associated with a registered examination paper.
    struct Paper {
        bytes32 paperId;
        address owner;
        string cid;
        bytes32 fileHash;
        uint64 releaseTime;
        uint8 threshold;
        address[] custodians;
        bool active;
    }

    /// @notice Center authorization parameters.
    struct CenterInfo {
        string publicKey;
        string endpoint;
        bool authorized;
    }

    // -------------------------------------------------------------------------
    // Storage
    // -------------------------------------------------------------------------

    /// @dev Maps paperId to paper metadata.
    mapping(bytes32 => Paper) internal _papers;

    /// @dev Maps paperId => custodian address => boolean indicating custodian membership on that paper.
    mapping(bytes32 => mapping(address => bool)) internal _isPaperCustodian;

    /// @dev Maps paperId => center address => CenterInfo.
    mapping(bytes32 => mapping(address => CenterInfo)) internal _centerInfo;

    /// @dev Maps paperId => list of currently authorized exam center addresses.
    mapping(bytes32 => address[]) internal _authorizedCenters;

    /// @dev Maps paperId => center address => 1-based index in _authorizedCenters array for O(1) swap-and-pop.
    mapping(bytes32 => mapping(address => uint256)) internal _centerIndex;

    /// @dev Maps paperId => custodian address => center address => boolean indicating delivery logged.
    mapping(bytes32 => mapping(address => mapping(address => bool))) internal _deliveryRecorded;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    /// @notice Emitted when a new question paper is registered.
    event PaperRegistered(
        bytes32 indexed paperId,
        address indexed owner,
        string cid,
        bytes32 fileHash,
        uint64 releaseTime,
        uint8 threshold,
        address[] custodians
    );

    /// @notice Emitted when an exam center is authorized for a paper.
    event CenterAuthorized(
        bytes32 indexed paperId,
        address indexed center,
        string publicKey,
        string endpoint
    );

    /// @notice Emitted when an exam center's authorization is revoked for a paper.
    event CenterRevoked(
        bytes32 indexed paperId,
        address indexed center
    );

    /// @notice Emitted when a custodian records share delivery to an authorized center.
    event ShareDeliveryRecorded(
        bytes32 indexed paperId,
        address indexed custodian,
        address indexed center,
        bool success,
        uint256 timestamp
    );

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /**
     * @notice Initializes the contract and assigns the deployer DEFAULT_ADMIN_ROLE.
     */
    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    // -------------------------------------------------------------------------
    // Paper Management
    // -------------------------------------------------------------------------

    /**
     * @notice Registers a new examination paper with immutable release time T.
     * @dev Reverts if any validation rule fails. T cannot be changed once set.
     * @param paperId Unique 32-byte identifier for the question paper.
     * @param cid IPFS Content Identifier (CID) where ciphertext C is pinned.
     * @param fileHash SHA-256 cryptographic digest of the ciphertext C.
     * @param releaseTime Unix timestamp T after which shares may be released.
     * @param threshold Minimum number of custodian shares (k) required for reconstruction.
     * @param custodians Array of custodian addresses assigned to hold Shamir shares for this paper.
     */
    function registerPaper(
        bytes32 paperId,
        string calldata cid,
        bytes32 fileHash,
        uint64 releaseTime,
        uint8 threshold,
        address[] calldata custodians
    ) external onlyRole(OWNER_ROLE) {
        require(paperId != bytes32(0), "ChronoSeal: paperId cannot be zero");
        require(!_papers[paperId].active, "ChronoSeal: paperId already registered");
        require(bytes(cid).length > 0, "ChronoSeal: cid cannot be empty");
        require(fileHash != bytes32(0), "ChronoSeal: fileHash cannot be zero");
        require(releaseTime > block.timestamp, "ChronoSeal: releaseTime must be in future");

        uint256 n = custodians.length;
        require(threshold >= 1, "ChronoSeal: threshold must be at least 1");
        require(threshold <= n, "ChronoSeal: threshold cannot exceed custodian count");
        require(n <= MAX_CUSTODIANS, "ChronoSeal: custodian count exceeds MAX_CUSTODIANS");

        for (uint256 i = 0; i < n; i++) {
            address custodian = custodians[i];
            require(custodian != address(0), "ChronoSeal: custodian cannot be zero address");
            require(hasRole(CUSTODIAN_ROLE, custodian), "ChronoSeal: account lacks CUSTODIAN_ROLE");
            require(!_isPaperCustodian[paperId][custodian], "ChronoSeal: duplicate custodian in list");

            _isPaperCustodian[paperId][custodian] = true;
        }

        _papers[paperId] = Paper({
            paperId: paperId,
            owner: msg.sender,
            cid: cid,
            fileHash: fileHash,
            releaseTime: releaseTime,
            threshold: threshold,
            custodians: custodians,
            active: true
        });

        emit PaperRegistered(
            paperId,
            msg.sender,
            cid,
            fileHash,
            releaseTime,
            threshold,
            custodians
        );
    }

    // -------------------------------------------------------------------------
    // Center Management
    // -------------------------------------------------------------------------

    /**
     * @notice Authorizes an exam center to receive pushed shares for a paper.
     * @dev Only the paper's original owner can authorize centers, and only prior to release time T.
     * Centers added after T would miss the push event; therefore, center authorization is locked at T.
     * @param paperId Unique identifier of the target paper.
     * @param center Address of the exam center.
     * @param publicKey Public encryption key (e.g., RSA-OAEP) used by custodians to encrypt shares.
     * @param endpoint HTTP/HTTPS URL destination for custodian push delivery.
     */
    function authorizeCenter(
        bytes32 paperId,
        address center,
        string calldata publicKey,
        string calldata endpoint
    ) external {
        Paper storage paper = _papers[paperId];
        require(paper.active, "ChronoSeal: paper does not exist");
        require(msg.sender == paper.owner, "ChronoSeal: caller is not paper owner");
        require(block.timestamp < paper.releaseTime, "ChronoSeal: releaseTime already reached");
        require(center != address(0), "ChronoSeal: center cannot be zero address");
        require(hasRole(CENTER_ROLE, center), "ChronoSeal: account lacks CENTER_ROLE");
        require(bytes(publicKey).length > 0, "ChronoSeal: publicKey cannot be empty");
        require(bytes(endpoint).length > 0, "ChronoSeal: endpoint cannot be empty");

        if (!_centerInfo[paperId][center].authorized) {
            _authorizedCenters[paperId].push(center);
            _centerIndex[paperId][center] = _authorizedCenters[paperId].length;
        }

        _centerInfo[paperId][center] = CenterInfo({
            publicKey: publicKey,
            endpoint: endpoint,
            authorized: true
        });

        emit CenterAuthorized(paperId, center, publicKey, endpoint);
    }

    /**
     * @notice Revokes authorization for an exam center before release time T.
     * @dev Removes the center from the active list via swap-and-pop.
     * @param paperId Unique identifier of the target paper.
     * @param center Address of the center to revoke.
     */
    function revokeCenter(bytes32 paperId, address center) external {
        Paper storage paper = _papers[paperId];
        require(paper.active, "ChronoSeal: paper does not exist");
        require(msg.sender == paper.owner, "ChronoSeal: caller is not paper owner");
        require(block.timestamp < paper.releaseTime, "ChronoSeal: releaseTime already reached");
        require(_centerInfo[paperId][center].authorized, "ChronoSeal: center not authorized");

        uint256 index1Based = _centerIndex[paperId][center];
        uint256 index = index1Based - 1;
        uint256 lastIndex = _authorizedCenters[paperId].length - 1;

        if (index != lastIndex) {
            address lastCenter = _authorizedCenters[paperId][lastIndex];
            _authorizedCenters[paperId][index] = lastCenter;
            _centerIndex[paperId][lastCenter] = index1Based;
        }

        _authorizedCenters[paperId].pop();
        delete _centerIndex[paperId][center];
        delete _centerInfo[paperId][center];

        emit CenterRevoked(paperId, center);
    }

    // -------------------------------------------------------------------------
    // Delivery Audit
    // -------------------------------------------------------------------------

    /**
     * @notice Records custodian push delivery status to an authorized center.
     * @dev Callable only by a custodian assigned to paperId, only when block.timestamp >= releaseTime.
     * Reverts on duplicate records to prevent log spamming or double-acknowledgments.
     * @param paperId Unique identifier of the question paper.
     * @param center Target exam center address.
     * @param success Boolean indicating whether delivery was successful.
     */
    function recordShareDelivery(
        bytes32 paperId,
        address center,
        bool success
    ) external {
        Paper storage paper = _papers[paperId];
        require(paper.active, "ChronoSeal: paper does not exist");
        require(_isPaperCustodian[paperId][msg.sender], "ChronoSeal: caller not listed custodian");
        require(block.timestamp >= paper.releaseTime, "ChronoSeal: releaseTime not yet reached");
        require(_centerInfo[paperId][center].authorized, "ChronoSeal: target center not authorized");
        require(!_deliveryRecorded[paperId][msg.sender][center], "ChronoSeal: delivery already recorded");

        if (success) {
            _deliveryRecorded[paperId][msg.sender][center] = true;
        }

        emit ShareDeliveryRecorded(paperId, msg.sender, center, success, block.timestamp);
    }

    // -------------------------------------------------------------------------
    // Getters & Views
    // -------------------------------------------------------------------------

    /**
     * @notice Returns the full metadata for a registered paper.
     * @param paperId Identifier of the paper.
     */
    function getPaper(bytes32 paperId) external view returns (Paper memory) {
        require(_papers[paperId].active, "ChronoSeal: paper does not exist");
        return _papers[paperId];
    }

    /**
     * @notice Returns the array of custodian addresses for a registered paper.
     * @param paperId Identifier of the paper.
     */
    function getCustodians(bytes32 paperId) external view returns (address[] memory) {
        require(_papers[paperId].active, "ChronoSeal: paper does not exist");
        return _papers[paperId].custodians;
    }

    /**
     * @notice Returns the array of currently authorized center addresses for a paper.
     * @param paperId Identifier of the paper.
     */
    function getAuthorizedCenters(bytes32 paperId) external view returns (address[] memory) {
        require(_papers[paperId].active, "ChronoSeal: paper does not exist");
        return _authorizedCenters[paperId];
    }

    /**
     * @notice Returns center authorization details (public key, endpoint, authorization flag).
     * @param paperId Identifier of the paper.
     * @param center Address of the exam center.
     * @return publicKey Center's public key string for asymmetric share encryption.
     * @return endpoint Center's destination URL for custodian push delivery.
     * @return authorized Boolean indicating active authorization status.
     */
    function getCenterInfo(
        bytes32 paperId,
        address center
    ) external view returns (string memory publicKey, string memory endpoint, bool authorized) {
        require(_papers[paperId].active, "ChronoSeal: paper does not exist");
        CenterInfo storage info = _centerInfo[paperId][center];
        return (info.publicKey, info.endpoint, info.authorized);
    }

    /**
     * @notice Checks whether block.timestamp has reached or passed the release time T.
     * @dev CAUTION ON ETH_CALL: View calls executed via eth_call execute in a simulated block context
     * which may differ from the latest mined block. Off-chain custodian services MUST compare T
     * against `provider.getBlock("latest").timestamp` rather than relying solely on this view.
     * @param paperId Identifier of the paper.
     * @return True if block.timestamp >= releaseTime, false otherwise.
     */
    function releaseTimeReached(bytes32 paperId) external view returns (bool) {
        require(_papers[paperId].active, "ChronoSeal: paper does not exist");
        return block.timestamp >= _papers[paperId].releaseTime;
    }
}
