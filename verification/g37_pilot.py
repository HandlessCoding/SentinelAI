"""Run the bounded G37 pilot in the order declared by its acceptance criteria."""


def run_pilot(pilot):
    """Keep the combined capture open until restart evidence has been recorded."""
    with pilot.capture("baseline"):
        pilot.measure_baseline()
    pilot.verify_capture("baseline")

    with pilot.capture("combined"):
        restart = pilot.measure_combined()
    pilot.verify_capture("combined")
    pilot.verify_duplicate()
    return restart
