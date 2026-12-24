=head1 NAME

Local::Rx::Type::Distribution - a value is a non-empty distribution name

=head1 SYNOPSIS

This is a user-defined type for L<Data::Rx>:

	use Data::Rx;
	use Local::Rx::Type::Distribution;

	Data::Rx->new({
		type_plugins => [qw(
			Local::Rx::Type::Distribution
			)],
	});

This is automatically loaded in C<Local::Rx>:

	use FindBin qw($RealBin);
	use lib "$RealBin/lib";

	my $rx = Local::Rx->new;

In your Rx specification, use the tag C<tag:example.com,EXAMPLE:rx/distribution>:

	my $rx = {
		type => '//rec',
		required => {
			distribution => { type => 'tag:example.com,EXAMPLE:rx/distribution', },
			},
		...
		};

=head1 DESCRIPTION

This is a user-defined type for L<Data::Rx> that checks that a
distribution name is defined, is not a reference, and is not empty
or only whitespace.

=head1 SEE ALSO

=over 4

=item * L<Data::Rx::CommonType::EasyNew>

=item * L<Data::Rx>

=item * L<https://rx.codesimply.com/>

=cut

=head1 SOURCE AVAILABILITY

Although this module may come with your L<CPANSA::DB> distribution,
it is not indexed by PAUSE.

This module is on Github:

	https://github.com/briandfoy/cpan-security-advisories

=head1 AUTHOR

brian d foy, C<< <briandfoy@pobox.com> >>

=head1 COPYRIGHT AND LICENSE

Copyright © 2026-2027, brian d foy C<< <briandfoy@pobox.com> >>. All rights reserved.

This software is available under the Artistic License 2.0.

=cut

package # hide from PAUSE
	Local::Rx::Type::Distribution;
use parent 'Data::Rx::CommonType::EasyNew';

sub type_uri {
	'tag:example.com,EXAMPLE:rx/distribution',
	}

sub assert_valid {
	my ($self, $value) = @_;
	if( ! defined $value ) {
		return $self->fail({
			error => [ qw(type) ],
			message => "distribution value is not defined",
			value => $value,
			})
		}
	elsif( ref $value ) {
		return $self->fail({
			error => [ qw(type) ],
			message => "distribution value is a reference",
			value => $value,
			})
		}
	elsif( $value !~ m/\S/ ) {
		return $self->fail({
			error => [ qw(type) ],
			message => "distribution value <$value> is empty",
			value => $value,
			})
		}
	return 1;
	}

__PACKAGE__;
