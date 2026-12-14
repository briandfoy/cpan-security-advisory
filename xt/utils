use v5.42;
use utf8;
use Cwd qw(abs_path);
use FindBin qw($Bin);
use lib abs_path("$Bin/../../util/lib");

use Test::More;

my $class = 'Local::CPANSA';
my $function = 'get_ignored_cves';

subtest 'load' => sub {
	use_ok $class, $function;
	can_ok __PACKAGE__, $function;
	};

subtest 'skips comments and blank lines' => sub {
	my $data = <<~'HERE';
		# a comment
		CVE-2018-3906      Samsung SmartThings

		   # an indented comment
		CVE-2019-9423      OpenCV
		HERE

	my $ignored = get_ignored_cves( \$data );
	isa_ok $ignored, ref {};
	is_deeply [ sort keys $ignored->%* ], [ qw(CVE-2018-3906 CVE-2019-9423) ],
		'only the CVE lines are keys';
	};

subtest 'repository file' => sub {
	my $ignored = get_ignored_cves();
	isa_ok $ignored, ref {};
	my @bad = grep { ! /\ACVE-\d{4}-\d+\z/ } keys $ignored->%*;
	is scalar @bad, 0, 'every key is a CVE ID' or diag "bad keys: @bad";
	};

done_testing;
