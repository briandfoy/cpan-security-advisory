use strict;
use warnings;

use Test::More;

use Config qw(%Config);
use File::Spec::Functions qw(catfile);

my $RYL = find_ryl();
plan skip_all => 'No ryl' unless defined $RYL;

my @files = glob('{cpansa,external_reports,generated_reports}/*.yml');
diag( @files . ' files to test' );

my $start = time;
diag( "Checking with ryl" );

# --no-warnings drops warning-level findings (yamllint exits 0 for
# those too) and ryl's deprecation notice for the yamllint config.
# -o - sends the parsable output to stdout instead of stderr.
my @command = (
	$RYL, 'check', '--no-cache', '--no-warnings',
	'-f', 'parsable', '-o', '-',
	'-c', catfile( 'xt', 'yamllint.config' ),
	@files
	);

open my $fh, '-|', @command or BAIL_OUT( "Could not run ryl: $!" );
my %problems;
my @other;
while( my $line = <$fh> ) {
	if( $line =~ m/\A(.+?):\d+:\d+: / ) { push @{ $problems{$1} }, $line }
	else                                { push @other, $line }
	}
close $fh;
my $exit = $? >> 8;

ok( $exit == 0 || $exit == 1, "ryl ran (exit $exit)" ) or diag( @other );

foreach my $file ( @files ) {
	ok( ! exists $problems{$file}, "ryl clean for $file" )
		or diag( @{ $problems{$file} } );
	}

diag( "  Elapsed: " . (time-$start) . " seconds" );

done_testing();

sub find_ryl {
	my $found;
	foreach my $dir ( split /$Config{path_sep}/, $ENV{PATH} ) {
		my $bin = catfile( $dir, 'ryl' );
		next unless -x -e $bin;
		$found = $bin;
		diag( "ryl is $found" );
		last;
		}

	return $found;
	}
