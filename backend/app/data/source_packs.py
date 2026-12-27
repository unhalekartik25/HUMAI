"""Three self-contained, objectively verifiable EdTech curriculum source packs."""

from typing import TypedDict


class FactEntry(TypedDict):
    """Single verifiable curriculum fact with exact ground-truth numeric tokens."""

    fact_id: str
    statement: str
    required_numbers: list[str]
    concept: str


class SourcePack(TypedDict):
    """Curriculum source pack for 3-agent study brief & quiz generation."""

    id: str
    title: str
    subject: str
    facts: list[FactEntry]


SOURCE_PACKS: dict[str, SourcePack] = {
    "photosynthesis": {
        "id": "photosynthesis",
        "title": "Photosynthesis & Cellular Respiration",
        "subject": "Biology",
        "facts": [
            {
                "fact_id": "FACT-01",
                "statement": (
                    "Photosynthesis converts 6 molecules of carbon dioxide (CO2) and 6 molecules of water "
                    "(H2O) using light energy into 1 glucose molecule (C6H12O6) and 6 O2 molecules."
                ),
                "required_numbers": ["6"],
                "concept": "Photosynthesis equation",
            },
            {
                "fact_id": "FACT-02",
                "statement": (
                    "In eukaryotic plant cells, photosynthesis takes place inside chloroplasts, "
                    "with light-dependent reactions occurring in the thylakoid membranes."
                ),
                "required_numbers": [],
                "concept": "Chloroplast & thylakoid",
            },
            {
                "fact_id": "FACT-03",
                "statement": (
                    "The Calvin cycle occurs in the chloroplast stroma and fixes carbon dioxide "
                    "using ATP and NADPH without directly requiring photons."
                ),
                "required_numbers": [],
                "concept": "Calvin cycle",
            },
            {
                "fact_id": "FACT-04",
                "statement": (
                    "Aerobic cellular respiration breaks down 1 glucose molecule to yield approximately "
                    "36 to 38 ATP molecules across glycolysis, the Krebs cycle, and oxidative phosphorylation."
                ),
                "required_numbers": ["36", "38"],
                "concept": "ATP yield",
            },
            {
                "fact_id": "FACT-05",
                "statement": (
                    "Glycolysis takes place in the cytoplasm and produces a net gain of 2 ATP "
                    "and 2 pyruvate molecules per glucose molecule."
                ),
                "required_numbers": ["2"],
                "concept": "Glycolysis yield",
            },
        ],
    },
    "newtons_laws": {
        "id": "newtons_laws",
        "title": "Newton's Laws & Kinematics",
        "subject": "Physics",
        "facts": [
            {
                "fact_id": "FACT-01",
                "statement": (
                    "Isaac Newton published his 3 laws of motion in Philosophiae Naturalis "
                    "Principia Mathematica in the year 1687."
                ),
                "required_numbers": ["3", "1687"],
                "concept": "Principia publication",
            },
            {
                "fact_id": "FACT-02",
                "statement": (
                    "Newton's First Law (inertia) states an object remains at rest or in uniform "
                    "straight-line motion unless acted upon by a net external force."
                ),
                "required_numbers": [],
                "concept": "Law of inertia",
            },
            {
                "fact_id": "FACT-03",
                "statement": (
                    "Newton's Second Law defines net force as mass times acceleration (F = m * a), "
                    "measured in newtons (1 N = 1 kg*m/s^2)."
                ),
                "required_numbers": ["1"],
                "concept": "Second Law F=ma",
            },
            {
                "fact_id": "FACT-04",
                "statement": (
                    "Near Earth's surface, standard gravitational acceleration is approximately "
                    "9.8 m/s^2 (rounded to 9.81 m/s^2 in precision calculations)."
                ),
                "required_numbers": ["9.8"],
                "concept": "Gravity constant g",
            },
            {
                "fact_id": "FACT-05",
                "statement": (
                    "Newton's Third Law states that every action force has an equal-magnitude "
                    "and opposite-direction reaction force acting on the interacting body."
                ),
                "required_numbers": [],
                "concept": "Action-reaction pairs",
            },
        ],
    },
    "industrial_rev": {
        "id": "industrial_rev",
        "title": "World History: Industrial Revolution",
        "subject": "History",
        "facts": [
            {
                "fact_id": "FACT-01",
                "statement": (
                    "The First Industrial Revolution began in Great Britain around 1760, "
                    "driven by mechanized textile production, coal power, and iron smelting."
                ),
                "required_numbers": ["1760"],
                "concept": "Origins in Britain",
            },
            {
                "fact_id": "FACT-02",
                "statement": (
                    "James Watt patented his improved steam engine with a separate condenser in 1769, "
                    "dramatically cutting coal fuel consumption."
                ),
                "required_numbers": ["1769"],
                "concept": "Watt steam engine",
            },
            {
                "fact_id": "FACT-03",
                "statement": (
                    "In 1764, James Hargreaves invented the spinning jenny, allowing a single worker "
                    "to spin 8 spools of thread simultaneously."
                ),
                "required_numbers": ["1764", "8"],
                "concept": "Spinning jenny",
            },
            {
                "fact_id": "FACT-04",
                "statement": (
                    "The Liverpool and Manchester Railway opened in 1830 as the world's first "
                    "inter-city steam-powered passenger railway."
                ),
                "required_numbers": ["1830"],
                "concept": "Steam railways",
            },
            {
                "fact_id": "FACT-05",
                "statement": (
                    "Rapid urbanization shifted populations from rural agriculture into factory cities "
                    "such as Manchester, prompting early labor reforms like the 1833 Factory Act."
                ),
                "required_numbers": ["1833"],
                "concept": "Urbanization & labor reform",
            },
        ],
    },
}


def get_source_pack(pack_id: str) -> SourcePack | None:
    """Return a curriculum source pack by ID."""
    return SOURCE_PACKS.get(pack_id)
