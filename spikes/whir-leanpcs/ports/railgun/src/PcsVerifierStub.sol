// SPDX-License-Identifier: MIT
pragma solidity ^0.8.7;

/**
 * @notice Stands where the leanPCS PIOP verifier goes, on a chain without the leanPCS EVM changes: it accepts every
 * proof. The measured results replace its gas with the leanPCS check's placeholder (16,013 gas per proof).
 */
contract PcsVerifierStub {
  // solhint-disable-next-line payable-fallback
  fallback() external {
    // solhint-disable-next-line no-inline-assembly
    assembly {
      mstore(0, 1)
      return(0, 32)
    }
  }
}
