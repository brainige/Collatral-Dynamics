from contracts.validation.schemas import check_generated


def main() -> None:
    if not check_generated():
        raise SystemExit("Generated schemas are missing, stale, or unexpected.")
    print("Generated schemas match the current contract models.")


if __name__ == "__main__":
    main()
