use v5.42;
use utf8;

package Local::CPANSA::ReviewQueue::Controller::SPA;
use Mojo::Base 'Mojolicious::Controller', -signatures;

use lib qw(/Users/brian/Dev/cpan-security-advisory/lib);
use lib qw(/Users/brian/Dev/cpan-security-advisory/util/lib);
use Local::Config::make_record;
use Local::CPANSA qw(:cve :file :reports);
use File::Basename qw(dirname);

sub main ($c) {
	my $cves = get_all_cve();

	$c->render(
		template => 'main_spa',
		format   => 'html',
		msg      => 'Welcome to the Mojolicious real-time web framework!',
		cves     => $cves,
		title    => 'CVE Review Queue'
		);
	}

sub ignore_cve ($c, $cve_details) {
	}

sub submit ($c) {
	my %hash;

	my $action = $c->param('action');

	my $cve_details = get_cve_data( $c->param('cve') );

	if( $action eq 'add' ) {
		my $all = $c->add_advisory($cve_details);

		$c->stash( cve => {
			cve         => $all->{'advisory'}{'cves'}[0],
			recorded    => $all->{'extra'}{'report_path'},
			description => $all->{'advisory'}{'description'},
			type        => 'recorded',
			main_module => $all->{'extra'}{'main_module'},
			ignored     => 0,
			recorded    => 1,
			unevaluated => 0,
			});
		}
	elsif( $action eq 'ignore' ) {
		$c->app->log->debug( "ignore_cve: " . $c->param('cve') );

		add_ignored_cve( $c->param('cve'), $c->param('description') );

		$c->stash( cve => {
			cve         => $c->param('cve'),
			description => $c->param('description'),
			type        => 'ignored',
			ignored     => 1,
			recorded    => 0,
			unevaluated => 0,
			});
		}
	else {
		$c->app->log->error( "Unrecognized action <$action>");
		$c->stash(
			status => 404,
			cve => {
				ignored     => 0,
				recorded    => 0,
				unevaluated => 1,
				type        => 'unevaluated',
				}
			);
		}

	$c->render(
		template => 'partials/list-item',
		format   => 'html',
		);
	}

sub guess_output_filename ( $namespace ) {
	state $root = do {
		require File::FindRoot;
		File::FindRoot->dir_contains( 'cpansa' );
		};

	my $basename = sprintf 'CPANSA-%s.yml', $namespace =~ s/::/-/gr;
	return catfile($root, $basename);
	}

sub add_advisory ($c, $cve_details) {
	my %advisory;
	my %extra;

	$extra{'main_module'} = $c->param('main_module');
	$extra{'distribution'} = $c->param('distribution');
	$extra{'main_module'} = $extra{'distribution'} =~ s/-/::/gr
		unless length( $extra{'main_module'} // '' );

	$c->app->log->debug( "add_advisory: distribution is <$extra{'distribution'}>" );

	$extra{'report_path'} = "" . Local::CPANSA::report_path( $c->param('distribution') );

	$advisory{'cves'}                     = [ $c->param('cve') ];
	$advisory{'id'}                       = sprintf( 'CPANSA-%s-%s', $extra{'distribution'}, $advisory{'cves'}[0] =~ s/CVE-//r ),
	$advisory{'description'}              = $c->param('description');
	$advisory{'references'}               = [ map { $_->{'url'} } $cve_details->{'references'}->@* ];
	$advisory{'reported'}                 = $cve_details->{'published'} =~ s/T.*//r;;
	$advisory{'severity'}                 = eval { lc $cve_details->{'metrics'}{'cvssMetricV31'}[0]{'cvssData'}{'baseSeverity'} };
	$advisory{'affected_versions'}        = [ split /\s*;\s*/, $c->param('affected-versions') // '' ];
	$advisory{'fixed_versions'}           = [ split /\s*;\s*/, $c->param('fixed-versions')    // '' ];
	$advisory{'github_security_advisory'} = [ $c->param('ghsa-id') || () ];

	$c->app->log->debug( "add_advisory: Hash: " . dumper(\%advisory) );

	my $data = load_report($extra{'report_path'});
	$data = new_meta($extra{'main_module'}) unless $data;
	$data->{'distribution'} //= $extra{'distribution'};

	push $data->{'advisories'}->@*, \%advisory;

	$c->app->log->debug( "DATA: " . Mojo::Util::dumper($data) );


	$c->app->log->debug( "add_advisory: Data: " . dumper($data) );

	save_report( $extra{'report_path'}, $data );

	my $message = sprintf 'CVE-%s for %s',
		$advisory{'cves'}[0] =~ s/\ACVE-//r, $extra{'distribution'};
	my @git = ( 'git', '-C', dirname( $extra{'report_path'} ) );
	system( @git, 'add', '--', $extra{'report_path'} ) == 0
		and system( @git, 'commit', '-q', '-m', $message, '--', $extra{'report_path'} ) == 0
		or $c->app->log->error( "add_advisory: could not commit <$extra{'report_path'}> as <$message>" );

	return {
		advisory => \%advisory,
		data     => $data,
		extra    => \%extra,
		};

	}

sub new_meta ( $namespace ) {
	my %hash;

	my( $package, $dist, $latest_version, $repo ) = do {
		if( $namespace eq 'perl' ) {
			( 'perl', 'perl', undef, 'https://github.com/Perl/perl5' )
			}
		else {
			state $rc = require MetaCPAN::Client;
			my( $package, $dist_name, $version, $repo );
			eval {
				my $mcpan = MetaCPAN::Client->new;
				my $package = $mcpan->package($namespace);
				$version = $package->version;
				my $dist = $mcpan->distribution($package->distribution);
				$dist_name = $dist->name;
				$repo = eval { $dist->github->{source} } if keys $dist->github->%*;
				};
			($package, $dist_name, $version, $repo );
			}
		};

	$hash{cpansa_version} = 2;
	$hash{darkpan}        = undef;
	$hash{distribution}   = $dist;
	$hash{last_checked}   = time;
	$hash{latest_version} = $latest_version;
	$hash{metacpan} = "https://metacpan.org/pod/" . $namespace;
	$hash{advisories} = [];

	\%hash;
	}

sub dumper { state $rc = require Data::Dumper; Data::Dumper->new([@_])->Indent(1)->Sortkeys(1)->Terse(1)->Useqq(1)->Dump }

1;
