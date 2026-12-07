use v5.20;

=head1 NAME

xt/rx-types.t - test the local Data::Rx types against good and bad values

=head1 SYNOPSIS

Run just this test:

	% prove xt/rx-types.t

=head1 DESCRIPTION

F<xt/validate.t> checks the real advisory files, which are all valid,
so it never shows that a type rejects a bad value. This test feeds
good and bad values to the local types directly.

=cut

use FindBin qw($RealBin);
use lib ( "$RealBin/lib", 'lib' );

use Test::More;

my $rx_class = 'Local::Rx';
use_ok $rx_class or BAIL_OUT( "$rx_class did not compile" );

my $rx = $rx_class->new;
isa_ok $rx, 'Data::Rx';

subtest 'metacpan-url' => sub {
	my $schema = $rx->make_schema({ type => 'tag:example.com,EXAMPLE:rx/metacpan-url' });

	my @good = qw(
		https://metacpan.org/pod/Some::Module
		https://metacpan.org/dist/Some-Dist
		https://metacpan.org/release/Some-Dist
		https://metacpan.org/pod/Some::Module/
		);

	my @bad = (
		undef,
		'',
		' ',
		'https://metacpan.org/pod/',
		'https://metacpan.org/pod',
		'https://metacpan.org/dist/',
		'https://metacpan.org/release/',
		'https://metacpan.org/',
		'https://metacpan.org',
		'https://metacpan.org/pod/ Some::Module',
		'https://metacpan.org/author/BDFOY',
		'http://metacpan.org/pod/Some::Module',
		'https://example.com/pod/Some::Module',
		'metacpan.org/pod/Some::Module',
		'Some::Module',
		);

	ok   $schema->check($_), "<$_> is valid" for @good;
	ok ! $schema->check($_), sprintf "<%s> is not valid", $_ // 'undef' for @bad;
	};

subtest 'metacpan in record' => sub {
	my $schema = $rx->make_schema({
		type     => '//rec',
		optional => {
			metacpan => { type => '//any', of => [ 'tag:example.com,EXAMPLE:rx/metacpan-url', '//nil' ] },
			},
		});

	ok   $schema->check( {} ), 'missing metacpan is valid';
	ok   $schema->check( { metacpan => undef } ), 'undef metacpan is valid';
	ok   $schema->check( { metacpan => 'https://metacpan.org/pod/Some::Module' } ), 'good metacpan is valid';
	ok ! $schema->check( { metacpan => 'https://metacpan.org/pod/' } ), 'metacpan without a name is not valid';
	ok ! $schema->check( { metacpan => '' } ), 'empty metacpan is not valid';
	};

subtest 'distribution' => sub {
	my $schema = $rx->make_schema({ type => 'tag:example.com,EXAMPLE:rx/distribution' });

	my @good = qw( Some-Dist perl JSON-SIMD );
	my @bad  = ( undef, '', ' ', "\t", "\n", [], {} );

	ok   $schema->check($_), "<$_> is valid" for @good;
	ok ! $schema->check($_), sprintf "<%s> is not valid", $_ // 'undef' for @bad;
	};

subtest 'distribution in record' => sub {
	my $schema = $rx->make_schema({
		type     => '//rec',
		required => {
			distribution => { type => 'tag:example.com,EXAMPLE:rx/distribution' },
			},
		});

	ok   $schema->check( { distribution => 'Some-Dist' } ), 'good distribution is valid';
	ok ! $schema->check( {} ), 'missing distribution is not valid';
	ok ! $schema->check( { distribution => undef } ), 'undef distribution is not valid';
	ok ! $schema->check( { distribution => '' } ), 'empty distribution is not valid';
	ok ! $schema->check( { distribution => '  ' } ), 'whitespace distribution is not valid';
	};

done_testing();
