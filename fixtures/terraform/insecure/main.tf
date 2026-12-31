# Deliberately insecure. Every resource here exists to trigger at least one rule;
# expected-findings.txt lists what the policies must report.

resource "aws_vpc" "main" {
  count      = 2
  cidr_block = "10.${10 + count.index}.0.0/16"
}

# One log covers only the first VPC. The second must still be reported.
resource "aws_flow_log" "first" {
  vpc_id               = aws_vpc.main[0].id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "arn:aws:s3:::cpe-fixture-flow-logs"
}

resource "aws_default_vpc" "default" {}

resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main[0].id

  ingress {
    protocol  = "-1"
    self      = true
    from_port = 0
    to_port   = 0
  }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main[0].id
  cidr_block              = "10.10.1.0/24"
  map_public_ip_on_launch = true
}

resource "aws_network_acl" "open" {
  vpc_id = aws_vpc.main[0].id

  ingress {
    rule_no    = 100
    protocol   = "tcp"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }
}

resource "aws_security_group" "admin" {
  name   = "admin-open"
  vpc_id = aws_vpc.main[0].id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTP from anywhere"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# A wide port range over IPv6 still covers RDP.
resource "aws_vpc_security_group_ingress_rule" "wide_v6" {
  security_group_id = aws_security_group.admin.id
  ip_protocol       = "tcp"
  from_port         = 1024
  to_port           = 3389
  cidr_ipv6         = "::/0"
}

resource "aws_instance" "app" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  subnet_id     = aws_subnet.public.id

  instance_market_options {
    market_type = "spot"
  }

  tags = {
    Environment = "prod"
  }
}

resource "aws_s3_bucket" "data" {
  bucket = "cpe-insecure-data-bucket"
}

resource "aws_s3_bucket_acl" "data" {
  bucket = aws_s3_bucket.data.id
  acl    = "public-read"
}

resource "aws_iam_policy" "admin" {
  name = "everything"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_policy" "s3_all" {
  name = "all-of-s3"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = { Effect = "Allow", Action = ["s3:*"], Resource = "*" }
  })
}

resource "aws_iam_role" "open_trust" {
  name = "assumable-by-anyone"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "inline" {
  name = "inline"
  role = aws_iam_role.open_trust.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "ec2:DescribeInstances", Resource = "*" }]
  })
}

resource "aws_iam_user" "ci" {
  name = "ci-deployer"
}

resource "aws_iam_access_key" "ci" {
  user = aws_iam_user.ci.name
}
