use strict;
use warnings;

use Test::More;

use CPAN::Audit::Version;
use YAML::XS qw(LoadFile);

=head1 NAME

yote.t - Yote 1.02 bundles no jQuery, so it reports no vulnerabilities

=head1 DESCRIPTION

Yote stopped distributing web files, so no jQuery advisory in
F<external_reports/jquery.yml> should apply to Yote 1.02. Yote 0.312,
which bundles jQuery 2.1.0, is checked too, so the test can't pass by
matching nothing.

=cut

my $file = 'external_reports/jquery.yml';
my $data = LoadFile($file);
my $cav  = CPAN::Audit::Version->new;

# like util/invert-third-party.pl, no affected_versions means all versions
my @ranges = map {
	my $v = $_->{affected_versions};
	map { $_ // '>=0' } ref $v ? @$v : $v;
	} @{ $data->{advisories} };

my( $yote ) = grep { $_->{name} eq 'Yote' } @{ $data->{perl_distributions} };
ok defined $yote, "$file has Yote" or BAIL_OUT 'no Yote';

is scalar advisories_for('1.02'), 0, 'Yote 1.02 reports no vulnerabilities';
cmp_ok scalar advisories_for('0.312'), '>', 0, 'Yote 0.312 reports vulnerabilities';

done_testing();

# the advisory ranges that match the jQuery that this Yote release bundles
sub advisories_for {
	my( $yote_version ) = @_;

	my @entries = grep {
		! $_->{does_not_distribute}
			&& ! $_->{ignore}
			&& defined $_->{distributed_library_version}
			&& $cav->in_range( $yote_version, $_->{perl_module_versions} )
		} @{ $yote->{affected} };

	return map {
		my $library = $_->{distributed_library_version};
		grep { $cav->in_range( $library, $_ ) } @ranges;
		} @entries;
	}
