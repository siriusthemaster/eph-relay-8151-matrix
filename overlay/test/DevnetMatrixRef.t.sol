// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console} from "forge-std/console.sol";
import {Base} from "./Base.t.sol";
import {Eip8151Forwarder} from "./Eip8151.t.sol";
import {RelayerParams} from "../src/RelayerParams.sol";
import {StealthForwarder, Sponsor} from "../src/StealthForwarder.sol";
import {StealthDelegate} from "../src/StealthDelegate.sol";
import {ISignatureTransfer} from "../src/interfaces/IExternal.sol";
import {MatrixPQAccount, MatrixECDSA1271} from "./mocks/DevnetMatrixMocks.sol";

/// @notice Local (revm) reference for devnet/RESULTS.md. Same 3 pull modes x 4 stealth account states as
///         client/devnet/matrix.mjs, run through the Eip8151Forwarder harness of Eip8151.t.sol. The harness
///         emulates EIP-8151 at the forwarder's single verification point, so the expected rows are the ones
///         Eip8151.t.sol asserts. Each cell prints one line "CELL|mode|state|outcome" that matrix.mjs --local compares.
contract DevnetMatrixRefTest is Base {
    Eip8151Forwarder h;
    address pqImpl;
    address ecdsaImpl;

    function setUp() public override {
        super.setUp();
        params = new RelayerParams(gov, bountyPool, 2 days, 30 days, false, address(this));
        h = new Eip8151Forwarder(params, ISignatureTransfer(permit2), 3100);
        fwd = h;
        delegate = new StealthDelegate(address(h));
        pqImpl = address(new MatrixPQAccount(makeAddr("authorizer")));
        ecdsaImpl = address(new MatrixECDSA1271());
        vm.txGasPrice(10 gwei);
    }

    function _setState(uint256 st) internal {
        if (st == 1) vm.etch(stealth, abi.encodePacked(hex"ef0100", address(delegate)));
        else if (st == 2) h.setFakeCode(stealth, abi.encodePacked(hex"ef0101", pqImpl));
        else if (st == 3) vm.etch(stealth, ecdsaImpl.code);
    }

    function _name(bool ok, bytes memory ret) internal pure returns (string memory) {
        if (ok) return "settles";
        if (ret.length < 4) return "reverts: empty data";
        bytes4 sel;
        assembly {
            sel := mload(add(ret, 32))
        }
        if (sel == StealthForwarder.SignerCodeRestricted.selector) return "reverts: SignerCodeRestricted";
        if (sel == StealthForwarder.BadSigner.selector) return "reverts: BadSigner";
        if (sel == StealthForwarder.DelegateFailed.selector) return "reverts: DelegateFailed";
        if (sel == bytes4(keccak256("BadSignature()"))) return "reverts: BadSignature";
        if (sel == bytes4(keccak256("InvalidContractSignature()"))) return "reverts: InvalidContractSignature";
        if (sel == bytes4(keccak256("InvalidSigner()"))) return "reverts: InvalidSigner";
        if (sel == bytes4(keccak256("InvalidSignature()"))) return "reverts: InvalidSignature";
        if (sel == 0x4e487b71) {
            uint256 code;
            assembly {
                code := mload(add(ret, 36))
            }
            return string.concat("reverts: Panic(", vm.toString(bytes32(code)), ")");
        }
        return string.concat("reverts: ", vm.toString(sel));
    }

    function test_matrix() public {
        string[3] memory modes = ["PERMIT", "PERMIT2", "DELEGATE"];
        string[4] memory states = ["EOA", "7702 0xef0100", "7851 0xef0101", "smart account"];
        for (uint256 m = 0; m < 3; m++) {
            for (uint256 st = 0; st < 4; st++) {
                uint256 snap = vm.snapshotState();
                address token = m == 2 ? address(plain) : address(eph);
                uint256 amount = m == 2 ? 100e6 : 1e18;
                uint256 maxFee = amount / 100;
                StealthForwarder.Withdrawal memory w = _w(token, amount, maxFee);
                bytes memory sig = _signW(w);
                StealthForwarder.Pull memory p;
                if (m == 0) p = _permitPull(w.amount);
                else if (m == 1) {
                    vm.prank(stealth);
                    eph.approve(permit2, type(uint256).max);
                    p = _permit2Pull(token, w.amount, w.maxFee, 7);
                } else {
                    p = _delegatePull();
                }
                _setState(st);
                Sponsor memory none = _noSponsor();
                vm.prank(relayer);
                (bool ok, bytes memory ret) = address(h).call(
                    abi.encodeCall(StealthForwarder.withdraw, (w, sig, p, maxFee, none))
                );
                console.log(string.concat("CELL|", modes[m], "|", states[st], "|", _name(ok, ret)));
                vm.revertToState(snap);
            }
        }
    }
}
