=head1 NAME

Local::Rx::Type::MetaCPAN_URL - a value looks like a MetaCPAN URL with a name

=head1 SYNOPSIS

This is a user-defined type for L<Data::Rx>:

	use Data::Rx;
	use Local::Rx::Type::MetaCPAN_URL;

	Data::Rx->new({
		type_plugins => [qw(
			Local::Rx::Type::MetaCPAN_URL
			)],
	});

This is automatically loaded in C<Local::Rx>:

	use FindBin qw($RealBin);
	use lib "$RealBin/lib";

	my $rx = Local::Rx->new;

In your Rx specification, use the tag C<tag:example.com,EXAMPLE:rx/metacpan-url>:

	my $rx = {
		type => '//rec',
		required => {
			metacpan => { type => 'tag:example.com,EXAMPLE:rx/metacpan-url', },
			},
		...
		};

=head1 DESCRIPTION

This is a user-defined type for L<Data::Rx> that checks that a value
is a MetaCPAN link that includes a module or distribution name, such
as C<https://metacpan.org/pod/Some::Module>. A link that stops after
C</pod/> fails.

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
	Local::Rx::Type::MetaCPAN_URL;
use parent 'Data::Rx::CommonType::EasyNew';

sub type_uri {
	'tag:example.com,EXAMPLE:rx/metacpan-url',
	}

sub assert_valid {
	my ($self, $value) = @_;
	if( ! defined $value ) {
		return $self->fail({
			error => [ qw(type) ],
			message => "MetaCPAN URL value is not defined",
			value => $value,
			})
		}
	elsif( $value !~ m{\Ahttps://metacpan\.org/(?:pod|dist|release)/[^/\s]+}a ) {
		$self->fail({
			error => [ qw(type) ],
			message => "MetaCPAN URL <$value> has no module or distribution name",
			value => $value,
			})
		}
	return 1;
	}

__PACKAGE__;
