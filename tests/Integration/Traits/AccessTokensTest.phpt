<?php declare(strict_types=1);

/**
 * @copyright Martin Procházka (c) 2026
 * @license   MIT License
 */

namespace JuniWalk\Tests\Integration\Traits;

require __DIR__.'/../../bootstrap.php';

use JuniWalk\Security\Exceptions\PermissionDeniedException;
use JuniWalk\Security\Interfaces\TokenProvider;
use JuniWalk\Security\Traits\AccessTokens;
use Nette\Application\LinkGenerator;
use Nette\Application\Request;
use Nette\Application\UI\Presenter;
use Nette\Caching\Storages\MemoryStorage;
use Nette\Http\UrlScript;
use Nette\Routing\RouteList;
use Nette\Security\SimpleIdentity;
use Ramsey\Uuid\Uuid;
use ReflectionProperty;
use Tester\Assert;
use Tester\TestCase;

/**
 * @testCase
 */
final class AccessTokensTest extends TestCase
{
	public function testTokenLifecycle(): void
	{
		[$presenter, $links] = $this->createPresenter();
		$token = $presenter->createToken(':Article:edit', ['id' => 42], new SimpleIdentity('user-1'));
		$request = $links->lastRequest ?? throw new \LogicException('Expected a generated request.');

		Assert::true(Uuid::isValid($token));
		Assert::same($token, $request->getParameter('token'));
		Assert::same('user-1', $request->getParameter('_identity'));

		$params = $request->getParameters();
		unset($params['_identity']);
		$params['id'] = '42';
		$params['extra'] = 'allowed';
		$request->setParameters($params);
		$this->setRequest($presenter, $request);

		Assert::same($token, $presenter->getToken());
		Assert::true($presenter->validateToken($token));
		Assert::true($presenter->validateToken($token));
		Assert::false($presenter->validateToken((string) Uuid::uuid4(), false));

		$params['id'] = '43';
		$request->setParameters($params);
		Assert::false($presenter->validateToken($token, false));
		Assert::exception(fn() => $presenter->validateToken($token), PermissionDeniedException::class);

		$params['id'] = '42';
		$request->setParameters($params);
		Assert::true($presenter->validateToken($token));

		$presenter->clearToken();
		Assert::false($presenter->validateToken($token, false));
		Assert::exception(fn() => $presenter->validateToken($token), PermissionDeniedException::class);
	}


	public function testExpiredAndExplicitlyClearedTokens(): void
	{
		[$presenter, $links] = $this->createPresenter();
		$expired = $presenter->createToken(':Article:edit', lifespan: '-1 second');
		$request = $links->lastRequest ?? throw new \LogicException('Expected a generated request.');
		$this->setRequest($presenter, $request);
		Assert::false($presenter->validateToken($expired, false));

		$token = $presenter->createToken(':Article:edit');
		$request = $links->lastRequest ?? throw new \LogicException('Expected a generated request.');
		$this->setRequest($presenter, $request);
		Assert::true($presenter->validateToken($token));
		$presenter->clearToken($token);
		Assert::false($presenter->validateToken($token, false));
	}


	/** @return array{Presenter&TokenProvider, LinkGenerator} */
	private function createPresenter(): array
	{
		$presenter = new class extends Presenter implements TokenProvider {
			use AccessTokens;
		};
		$links = new LinkGenerator(new RouteList, new UrlScript('https://example.com/'));
		$presenter->injectAccessTokens(new MemoryStorage, $links);

		return [$presenter, $links];
	}


	private function setRequest(Presenter $presenter, Request $request): void
	{
		$presenter->loadState($request->getParameters());
		(new ReflectionProperty(Presenter::class, 'request'))->setValue($presenter, $request);
	}
}

(new AccessTokensTest)->run();
