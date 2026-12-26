"""Written by scripts/derive_module_inputs.py. Do not edit by hand.

Module source -> input -> (first version read, last version read, resource type, setting).
Every released version between the two ends was read and gave this answer."""

TABLE: dict[str, dict[str, tuple[tuple[tuple[int, int, int], tuple[int, int, int], str, str], ...]]] = {
    "terraform-aws-modules/autoscaling/aws": {
        "instance_type": (
            ((6, 0, 0), (6, 10, 0), "aws_launch_template", "instance_type"),
            ((7, 0, 0), (7, 7, 0), "aws_launch_template", "instance_type"),
            ((8, 0, 0), (8, 3, 1), "aws_launch_template", "instance_type"),
            ((9, 0, 0), (9, 3, 2), "aws_launch_template", "instance_type"),
        ),
    },
    "terraform-aws-modules/lambda/aws": {
        "memory_size": (
            ((4, 0, 0), (4, 18, 0), "aws_lambda_function", "memory_size"),
            ((5, 0, 0), (5, 3, 0), "aws_lambda_function", "memory_size"),
            ((6, 0, 0), (6, 8, 0), "aws_lambda_function", "memory_size"),
            ((7, 0, 0), (7, 21, 1), "aws_lambda_function", "memory_size"),
            ((8, 0, 0), (8, 13, 4), "aws_lambda_function", "memory_size"),
        ),
    },
    "terraform-aws-modules/rds/aws": {
        "allocated_storage": (
            ((5, 0, 0), (5, 9, 0), "aws_db_instance", "allocated_storage"),
            ((6, 5, 1), (6, 13, 1), "aws_db_instance", "allocated_storage"),
            ((7, 0, 0), (7, 2, 2), "aws_db_instance", "allocated_storage"),
        ),
        "instance_class": (
            ((5, 0, 0), (5, 9, 0), "aws_db_instance", "instance_class"),
            ((6, 0, 0), (6, 13, 1), "aws_db_instance", "instance_class"),
            ((7, 0, 0), (7, 2, 2), "aws_db_instance", "instance_class"),
        ),
        "iops": (
            ((5, 0, 0), (5, 9, 0), "aws_db_instance", "iops"),
            ((6, 0, 0), (6, 13, 1), "aws_db_instance", "iops"),
            ((7, 0, 0), (7, 2, 2), "aws_db_instance", "iops"),
        ),
        "max_allocated_storage": (
            ((5, 0, 0), (5, 9, 0), "aws_db_instance", "max_allocated_storage"),
            ((6, 0, 0), (6, 13, 1), "aws_db_instance", "max_allocated_storage"),
            ((7, 0, 0), (7, 2, 2), "aws_db_instance", "max_allocated_storage"),
        ),
    },
    "terraform-aws-modules/rds/aws//modules/db_instance": {
        "allocated_storage": (
            ((5, 0, 0), (5, 9, 0), "aws_db_instance", "allocated_storage"),
            ((6, 5, 1), (6, 13, 1), "aws_db_instance", "allocated_storage"),
            ((7, 0, 0), (7, 2, 2), "aws_db_instance", "allocated_storage"),
        ),
        "instance_class": (
            ((5, 0, 0), (5, 9, 0), "aws_db_instance", "instance_class"),
            ((6, 0, 0), (6, 13, 1), "aws_db_instance", "instance_class"),
            ((7, 0, 0), (7, 2, 2), "aws_db_instance", "instance_class"),
        ),
        "iops": (
            ((5, 0, 0), (5, 9, 0), "aws_db_instance", "iops"),
            ((6, 0, 0), (6, 13, 1), "aws_db_instance", "iops"),
            ((7, 0, 0), (7, 2, 2), "aws_db_instance", "iops"),
        ),
        "max_allocated_storage": (
            ((5, 0, 0), (5, 9, 0), "aws_db_instance", "max_allocated_storage"),
            ((6, 0, 0), (6, 13, 1), "aws_db_instance", "max_allocated_storage"),
            ((7, 0, 0), (7, 2, 2), "aws_db_instance", "max_allocated_storage"),
        ),
    },
}
