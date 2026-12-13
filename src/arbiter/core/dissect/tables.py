"""Reference tables for UDS (ISO 14229), KWP2000 (ISO 14230), OBD-II (SAE J1979) and DTCs."""

from __future__ import annotations

from collections.abc import Callable

# Service id -> (name, short abbreviation). KWP2000-only services are marked so they are not mistaken for UDS.
UDS_SERVICES: dict[int, tuple[str, str]] = {
    0x10: ("DiagnosticSessionControl", "DSC"),
    0x11: ("ECUReset", "ER"),
    0x12: ("ReadFreezeFrameData (KWP)", "RFFD"),
    0x13: ("ReadDiagnosticTroubleCodes (KWP)", "RDTC"),
    0x14: ("ClearDiagnosticInformation", "CDTCI"),
    0x17: ("ReadStatusOfDiagnosticTroubleCodes (KWP)", "RSODTC"),
    0x18: ("ReadDiagnosticTroubleCodesByStatus (KWP)", "RDTCBS"),
    0x19: ("ReadDTCInformation", "RDTCI"),
    0x1A: ("ReadECUIdentification (KWP)", "REI"),
    0x20: ("StopDiagnosticSession (KWP)", "SPDS"),
    0x21: ("ReadDataByLocalIdentifier (KWP)", "RDBLI"),
    0x22: ("ReadDataByIdentifier", "RDBI"),
    0x23: ("ReadMemoryByAddress", "RMBA"),
    0x24: ("ReadScalingDataByIdentifier", "RSDBI"),
    0x27: ("SecurityAccess", "SA"),
    0x28: ("CommunicationControl", "CC"),
    0x29: ("Authentication", "AUTH"),
    0x2A: ("ReadDataByPeriodicIdentifier", "RDBPI"),
    0x2C: ("DynamicallyDefineDataIdentifier", "DDDI"),
    0x2E: ("WriteDataByIdentifier", "WDBI"),
    0x2F: ("InputOutputControlByIdentifier", "IOCBI"),
    0x30: ("InputOutputControlByLocalIdentifier (KWP)", "IOCBLI"),
    0x31: ("RoutineControl", "RC"),
    0x34: ("RequestDownload", "RD"),
    0x35: ("RequestUpload", "RU"),
    0x36: ("TransferData", "TD"),
    0x37: ("RequestTransferExit", "RTE"),
    0x38: ("RequestFileTransfer", "RFT"),
    0x3B: ("WriteDataByLocalIdentifier (KWP)", "WDBLI"),
    0x3D: ("WriteMemoryByAddress", "WMBA"),
    0x3E: ("TesterPresent", "TP"),
    0x81: ("StartCommunication (KWP)", "STC"),
    0x82: ("StopCommunication (KWP)", "SPC"),
    0x83: ("AccessTimingParameter", "ATP"),
    0x84: ("SecuredDataTransmission", "SDT"),
    0x85: ("ControlDTCSetting", "CDTCS"),
    0x86: ("ResponseOnEvent", "ROE"),
    0x87: ("LinkControl", "LC"),
}

# Negative response codes: the book's Table 4-3 plus the rest of ISO 14229-1 Annex A.
NRC: dict[int, tuple[str, str]] = {
    0x10: ("generalReject", "GR"),
    0x11: ("serviceNotSupported", "SNS"),
    0x12: ("subFunctionNotSupported", "SFNS"),
    0x13: ("incorrectMessageLengthOrInvalidFormat", "IMLOIF"),
    0x14: ("responseTooLong", "RTL"),
    0x21: ("busyRepeatRequest", "BRR"),
    0x22: ("conditionsNotCorrect", "CNC"),
    0x24: ("requestSequenceError", "RSE"),
    0x25: ("noResponseFromSubnetComponent", "NRFSC"),
    0x26: ("failurePreventsExecutionOfRequestedAction", "FPEORA"),
    0x31: ("requestOutOfRange", "ROOR"),
    0x33: ("securityAccessDenied", "SAD"),
    0x34: ("authenticationRequired", "AR"),
    0x35: ("invalidKey", "IK"),
    0x36: ("exceededNumberOfAttempts", "ENOA"),
    0x37: ("requiredTimeDelayNotExpired", "RTDNE"),
    0x70: ("uploadDownloadNotAccepted", "UDNA"),
    0x71: ("transferDataSuspended", "TDS"),
    0x72: ("generalProgrammingFailure", "GPF"),
    0x73: ("wrongBlockSequenceCounter", "WBSC"),
    0x78: ("requestCorrectlyReceived-ResponsePending", "RCRRP"),
    0x7E: ("subFunctionNotSupportedInActiveSession", "SFNSIAS"),
    0x7F: ("serviceNotSupportedInActiveSession", "SNSIAS"),
    0x81: ("rpmTooHigh", "RPMTH"),
    0x82: ("rpmTooLow", "RPMTL"),
    0x83: ("engineIsRunning", "EIR"),
    0x84: ("engineIsNotRunning", "EINR"),
    0x85: ("engineRunTimeTooLow", "ERTTL"),
    0x86: ("temperatureTooHigh", "TEMPTH"),
    0x87: ("temperatureTooLow", "TEMPTL"),
    0x88: ("vehicleSpeedTooHigh", "VSTH"),
    0x89: ("vehicleSpeedTooLow", "VSTL"),
    0x8A: ("throttlePedalTooHigh", "TPTH"),
    0x8B: ("throttlePedalTooLow", "TPTL"),
    0x8C: ("transmissionRangeNotInNeutral", "TRNIN"),
    0x8D: ("transmissionRangeNotInGear", "TRNIG"),
    0x8F: ("brakeSwitchesNotClosed", "BSNC"),
    0x90: ("shifterLeverNotInPark", "SLNIP"),
    0x91: ("torqueConverterClutchLocked", "TCCL"),
    0x92: ("voltageTooHigh", "VTH"),
    0x93: ("voltageTooLow", "VTL"),
}

SESSIONS = {
    0x01: "defaultSession",
    0x02: "programmingSession",
    0x03: "extendedDiagnosticSession",
    0x04: "safetySystemDiagnosticSession",
    0x40: "EOLExtendedSession (OEM)",
    0x60: "OEM development session",
}
RESET_TYPES = {
    0x01: "hardReset",
    0x02: "keyOffOnReset",
    0x03: "softReset",
    0x04: "enableRapidPowerShutDown",
    0x05: "disableRapidPowerShutDown",
}
COMM_CONTROL = {
    0x00: "enableRxAndTx",
    0x01: "enableRxAndDisableTx",
    0x02: "disableRxAndEnableTx",
    0x03: "disableRxAndTx",
}
DTC_SETTING = {0x01: "on", 0x02: "off"}
ROUTINE_CONTROL = {0x01: "startRoutine", 0x02: "stopRoutine", 0x03: "requestRoutineResults"}
READ_DTC_SUB = {
    0x01: "reportNumberOfDTCByStatusMask",
    0x02: "reportDTCByStatusMask",
    0x03: "reportDTCSnapshotIdentification",
    0x04: "reportDTCSnapshotRecordByDTCNumber",
    0x06: "reportDTCExtDataRecordByDTCNumber",
    0x0A: "reportSupportedDTC",
    0x0B: "reportFirstTestFailedDTC",
    0x0E: "reportMostRecentConfirmedDTC",
    0x14: "reportDTCFaultDetectionCounter",
}
DTC_STATUS_BITS = (
    "testFailed",
    "testFailedThisOperationCycle",
    "pendingDTC",
    "confirmedDTC",
    "testNotCompletedSinceLastClear",
    "testFailedSinceLastClear",
    "testNotCompletedThisOperationCycle",
    "warningIndicatorRequested",
)

DIDS: dict[int, str] = {
    0xF180: "BootSoftwareIdentification",
    0xF181: "ApplicationSoftwareIdentification",
    0xF182: "ApplicationDataIdentification",
    0xF183: "BootSoftwareFingerprint",
    0xF184: "ApplicationSoftwareFingerprint",
    0xF186: "ActiveDiagnosticSession",
    0xF187: "VehicleManufacturerSparePartNumber",
    0xF188: "VehicleManufacturerECUSoftwareNumber",
    0xF189: "VehicleManufacturerECUSoftwareVersionNumber",
    0xF18A: "SystemSupplierIdentifier",
    0xF18B: "ECUManufacturingDate",
    0xF18C: "ECUSerialNumber",
    0xF190: "VIN",
    0xF191: "VehicleManufacturerECUHardwareNumber",
    0xF192: "SystemSupplierECUHardwareNumber",
    0xF193: "SystemSupplierECUHardwareVersionNumber",
    0xF194: "SystemSupplierECUSoftwareNumber",
    0xF195: "SystemSupplierECUSoftwareVersionNumber",
    0xF197: "SystemNameOrEngineType",
    0xF198: "RepairShopCodeOrTesterSerialNumber",
    0xF199: "ProgrammingDate",
    0xF19D: "ECUInstallationDate",
    0xF19E: "ODXFile",
    0xFF00: "UDSVersion",
}
ASCII_DIDS = {
    0xF187,
    0xF188,
    0xF189,
    0xF18A,
    0xF18C,
    0xF190,
    0xF191,
    0xF192,
    0xF193,
    0xF194,
    0xF195,
    0xF197,
    0xF198,
    0xF19E,
}

OBD_MODES = {
    0x01: "Show current data",
    0x02: "Show freeze frame data",
    0x03: "Show stored DTCs",
    0x04: "Clear DTCs and stored values",
    0x05: "Oxygen sensor monitoring (non-CAN)",
    0x06: "On-board monitoring test results",
    0x07: "Show pending DTCs",
    0x08: "Control on-board system",
    0x09: "Request vehicle information",
    0x0A: "Show permanent DTCs",
}

Formula = Callable[[bytes], float | str]


def _u16(d: bytes) -> int:
    return (d[0] << 8) | d[1]


def _supported(base: int) -> Formula:
    def f(d: bytes) -> str:
        bits = int.from_bytes(d[:4], "big")
        pids = [base + i + 1 for i in range(32) if bits & (1 << (31 - i))]
        return " ".join(f"{p:02X}" for p in pids) or "none"

    return f


def _monitor(d: bytes) -> str:
    return f"MIL {'on' if d[0] & 0x80 else 'off'}, {d[0] & 0x7F} DTC(s)"


OBD_STANDARDS = {
    1: "OBD-II (CARB)",
    2: "OBD (EPA)",
    3: "OBD and OBD-II",
    4: "OBD-I",
    5: "Not OBD compliant",
    6: "EOBD (Europe)",
    7: "EOBD and OBD-II",
    9: "EOBD, OBD and OBD-II",
    10: "JOBD (Japan)",
    13: "JOBD and EOBD",
    17: "Engine Manufacturer Diagnostics (EMD)",
}

# PID -> (name, unit, bytes needed, formula)
OBD_PIDS: dict[int, tuple[str, str, int, Formula]] = {
    0x00: ("PIDs supported [01-20]", "", 4, _supported(0x00)),
    0x01: ("Monitor status since DTCs cleared", "", 4, _monitor),
    0x04: ("Calculated engine load", "%", 1, lambda d: d[0] * 100 / 255),
    0x05: ("Engine coolant temperature", "°C", 1, lambda d: d[0] - 40),
    0x06: ("Short term fuel trim, bank 1", "%", 1, lambda d: (d[0] - 128) * 100 / 128),
    0x07: ("Long term fuel trim, bank 1", "%", 1, lambda d: (d[0] - 128) * 100 / 128),
    0x08: ("Short term fuel trim, bank 2", "%", 1, lambda d: (d[0] - 128) * 100 / 128),
    0x09: ("Long term fuel trim, bank 2", "%", 1, lambda d: (d[0] - 128) * 100 / 128),
    0x0A: ("Fuel pressure", "kPa", 1, lambda d: d[0] * 3),
    0x0B: ("Intake manifold absolute pressure", "kPa", 1, lambda d: d[0]),
    0x0C: ("Engine RPM", "rpm", 2, lambda d: _u16(d) / 4),
    0x0D: ("Vehicle speed", "km/h", 1, lambda d: d[0]),
    0x0E: ("Timing advance", "° before TDC", 1, lambda d: d[0] / 2 - 64),
    0x0F: ("Intake air temperature", "°C", 1, lambda d: d[0] - 40),
    0x10: ("Mass air flow rate", "g/s", 2, lambda d: _u16(d) / 100),
    0x11: ("Throttle position", "%", 1, lambda d: d[0] * 100 / 255),
    0x1C: ("OBD standards this vehicle conforms to", "", 1, lambda d: OBD_STANDARDS.get(d[0], f"0x{d[0]:02X}")),
    0x1F: ("Run time since engine start", "s", 2, _u16),
    0x20: ("PIDs supported [21-40]", "", 4, _supported(0x20)),
    0x21: ("Distance traveled with MIL on", "km", 2, _u16),
    0x2F: ("Fuel tank level input", "%", 1, lambda d: d[0] * 100 / 255),
    0x31: ("Distance traveled since codes cleared", "km", 2, _u16),
    0x33: ("Absolute barometric pressure", "kPa", 1, lambda d: d[0]),
    0x40: ("PIDs supported [41-60]", "", 4, _supported(0x40)),
    0x42: ("Control module voltage", "V", 2, lambda d: _u16(d) / 1000),
    0x45: ("Relative throttle position", "%", 1, lambda d: d[0] * 100 / 255),
    0x46: ("Ambient air temperature", "°C", 1, lambda d: d[0] - 40),
    0x4D: ("Time run with MIL on", "min", 2, _u16),
    0x4E: ("Time since trouble codes cleared", "min", 2, _u16),
    0x51: ("Fuel type", "", 1, lambda d: d[0]),
    0x5C: ("Engine oil temperature", "°C", 1, lambda d: d[0] - 40),
    0x5E: ("Engine fuel rate", "L/h", 2, lambda d: _u16(d) / 20),
    0x60: ("PIDs supported [61-80]", "", 4, _supported(0x60)),
    0x80: ("PIDs supported [81-A0]", "", 4, _supported(0x80)),
    0xA0: ("PIDs supported [A1-C0]", "", 4, _supported(0xA0)),
    0xA6: ("Odometer", "km", 4, lambda d: int.from_bytes(d[:4], "big") / 10),
    0xC0: ("PIDs supported [C1-E0]", "", 4, _supported(0xC0)),
}

OBD_INFO_TYPES = {
    0x00: "Supported info types [01-20]",
    0x01: "VIN message count",
    0x02: "Vehicle Identification Number (VIN)",
    0x03: "Calibration ID message count",
    0x04: "Calibration ID",
    0x05: "CVN message count",
    0x06: "Calibration verification numbers (CVN)",
    0x08: "In-use performance tracking",
    0x0A: "ECU name",
    0x0D: "Engine serial number",
}

DTC_LETTERS = "PCBU"
DTC_SYSTEMS = {"P": "Powertrain", "C": "Chassis", "B": "Body", "U": "Network"}
DTC_KNOWN = {
    "P0068": "MAP/MAF - throttle position correlation (throttle body airflow performance)",
    "P0300": "Random/multiple cylinder misfire detected",
    "P0420": "Catalyst system efficiency below threshold (bank 1)",
    "P0477": "Exhaust pressure control valve low",
    "P0500": "Vehicle speed sensor malfunction",
    "P0171": "System too lean (bank 1)",
    "P0128": "Coolant thermostat below regulating temperature",
    "U0100": "Lost communication with ECM/PCM",
    "U0151": "Lost communication with restraint control module",
    "U0121": "Lost communication with ABS control module",
    "C0035": "Left front wheel speed sensor circuit",
    "B0001": "Driver frontal stage 1 deployment control",
}


def decode_dtc(hi: int, lo: int) -> str:
    """Two raw bytes to a five-character DTC, per the book's Table 4-2."""
    letter = DTC_LETTERS[(hi >> 6) & 0x3]
    return f"{letter}{(hi >> 4) & 0x3}{hi & 0xF:X}{lo >> 4:X}{lo & 0xF:X}"


def encode_dtc(code: str) -> bytes:
    code = code.strip().upper()
    hi = (DTC_LETTERS.index(code[0]) << 6) | (int(code[1]) << 4) | int(code[2], 16)
    return bytes([hi, int(code[3:5], 16)])


def dtc_range_hint(code: str) -> str:
    """Coarse meaning from SAE ranges when the exact code is unknown (the powertrain ranges listed in Chapter 4)."""
    if code in DTC_KNOWN:
        return DTC_KNOWN[code]
    system = DTC_SYSTEMS.get(code[0], "?")
    if code[0] == "P" and code[1] == "0":
        group = {
            "0": "Fuel/air metering, aux emissions",
            "1": "Fuel and air metering",
            "2": "Fuel and air metering (injector circuit)",
            "3": "Ignition system or misfire",
            "4": "Auxiliary emissions controls",
            "5": "Vehicle speed and idle control",
            "6": "Computer output circuit",
            "7": "Transmission",
            "8": "Transmission",
        }.get(code[2], "")
        return f"{system}: {group}" if group else system
    kind = "SAE standard" if code[1] in "023" else "manufacturer specific"
    return f"{system}, {kind}"


# VIN model year (position 10), per the book's Table 11-1 (30-year cycle).
VIN_YEAR = {c: y for c, y in zip("ABCDEFGHJKLMNPRSTVWXY123456789", range(1980, 2010), strict=True)}
WMI_REGION = {
    **dict.fromkeys("12345", "North America"),
    **dict.fromkeys("JKLMNPR", "Asia"),
    **dict.fromkeys("STUVWXYZ", "Europe"),
    **dict.fromkeys("6", "Oceania"),
    **dict.fromkeys("789", "South America"),
    **dict.fromkeys("ABCDEFGH", "Africa"),
}
WMI_MAKERS = {
    "1G1": "Chevrolet (USA)",
    "1G": "General Motors (USA)",
    "1FA": "Ford (USA)",
    "1FT": "Ford trucks (USA)",
    "1HG": "Honda (USA)",
    "1N": "Nissan (USA)",
    "2T": "Toyota (Canada)",
    "3VW": "Volkswagen (Mexico)",
    "4T": "Toyota (USA)",
    "5YJ": "Tesla (USA)",
    "JHM": "Honda (Japan)",
    "JN": "Nissan (Japan)",
    "JT": "Toyota (Japan)",
    "KM": "Hyundai (Korea)",
    "KN": "Kia (Korea)",
    "SAJ": "Jaguar (UK)",
    "WBA": "BMW (Germany)",
    "WDB": "Mercedes-Benz (Germany)",
    "WVW": "Volkswagen (Germany)",
    "WAU": "Audi (Germany)",
    "WP0": "Porsche (Germany)",
    "YV1": "Volvo (Sweden)",
    "ZFF": "Ferrari (Italy)",
    "VF1": "Renault (France)",
}


def decode_vin(vin: str) -> dict[str, str]:
    vin = vin.strip().upper()
    out = {"vin": vin, "wmi": vin[:3], "vds": vin[3:9], "vis": vin[9:]}
    out["region"] = WMI_REGION.get(vin[:1], "unknown")
    out["manufacturer"] = WMI_MAKERS.get(vin[:3]) or WMI_MAKERS.get(vin[:2]) or "unknown"
    if len(vin) >= 10:
        year = VIN_YEAR.get(vin[9])
        if year is not None:
            # Position 7 alphabetic marks the 2010+ cycle for North American passenger vehicles.
            if len(vin) >= 7 and vin[6].isalpha() and year < 2010:
                year += 30
            out["model_year"] = str(year)
    out["check_digit_valid"] = str(vin_check_digit(vin) == vin[8:9]) if len(vin) == 17 else "n/a"
    return out


_TRANSLIT = {
    **{str(i): i for i in range(10)},
    **dict(zip("ABCDEFGH", range(1, 9), strict=True)),
    **dict(zip("JKLMN", range(1, 6), strict=True)),
    "P": 7,
    "R": 9,
    **dict(zip("STUVWXYZ", range(2, 10), strict=True)),
}
_WEIGHTS = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)


def vin_check_digit(vin: str) -> str:
    total = sum(_TRANSLIT.get(c, 0) * w for c, w in zip(vin.upper(), _WEIGHTS, strict=False))
    r = total % 11
    return "X" if r == 10 else str(r)
