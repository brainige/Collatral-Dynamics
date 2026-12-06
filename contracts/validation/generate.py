from contracts.validation.schemas import generate_schemas


def main() -> None:
    count = generate_schemas()
    print(f"Generated {count} Draft 2020-12 contract schemas.")


if __name__ == "__main__":
    main()
